"""Fast skip certificates (closing O25). K proposers per slot, b crashed validators. Each live validator votes for
rank r's proposal if it arrives by DSKIP (measured from slot start), else votes SKIP for (t, r). A (t, r) is resolved
when 17 = ceil(0.8n) matching votes are verified at the observer (4 verification cores per rank). Inclusion finality:
first certified rank. Ordering finality (shared state): all ranks up to and including the lowest certified rank are
resolved. No rank certified -> all ops retry next slot. Neither quorum -> slow fallback costing TO."""
import sys, math, random, json, statistics
samples = json.load(open("ed25519_samples.json"))
def pct(xs, q): xs = sorted(xs); return xs[min(int(q*len(xs)), len(xs)-1)]
import os as _os
n = int(_os.environ.get('NIMBUS_N', '21')); cores = int(_os.environ.get('NIMBUS_CORES', '4'))
c0, td, sig, slot, TO = 0.005, 0.0512, 0.3, 0.25, 1.05
Q = math.ceil(0.8*n - 1e-9)
NFAST = [0]; NSLOW = [0]; NTO = [0]
QS = math.ceil(2*n/3 - 1e-9); FALLBACK = len(sys.argv) > 6 and sys.argv[6] == 'slow'
K, b, Dkm, DSKIP, seed = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5])
rng = random.Random(seed); R = Dkm/2
import os
STALL = float(os.environ.get('NIMBUS_STALL', '0'))
GAPS = [g/1000 for g in json.load(open('hiccups.json'))['gaps_us']] if STALL > 0 else []
LAM = 1.7 * STALL   # stalls per ms per core (measured x scale)
def stall(dur):
    if LAM <= 0 or dur <= 0: return 0.0
    k = 0; x = rng.expovariate(LAM)
    while x < dur: k += 1; x += rng.expovariate(LAM)
    return sum(rng.choice(GAPS) for _ in range(k))
def hop(p, q): return c0 + rng.lognormvariate(math.log(math.dist(p, q)/200 + 1e-4), sig)
def verify(arrivals):  # arrivals: list of (time, kind); returns (time kind reaches Q verified, kind) earliest
    free = [0.0]*cores; cnt = {'P': 0, 'S': 0}
    for a, kd in sorted(arrivals):
        i = min(range(cores), key=lambda j: free[j]); st = max(a, free[i]); sv = rng.choice(samples); f = st + sv + stall(sv); free[i] = f
        cnt[kd] += 1
        if cnt[kd] >= Q: return f, kd       # approx: completion order ~ arrival order
    return None, None
def resolve(pts, L, o, silent):
    arr = []
    for v in range(n):
        if v in silent: continue
        if L is None: t_vote, kd = DSKIP, 'S'
        else:
            a = td + hop(pts[L], pts[v]) + stall(0.1)
            t_vote, kd = (a, 'P') if a <= DSKIP else (DSKIP, 'S')
        arr.append((t_vote + hop(pts[v], pts[o]), kd))
    t, kd = verify(arr)
    if t is not None: NFAST[0] += 1; return t, kd
    if not FALLBACK: NTO[0] += 1; return TO, 'S'
    # slow fallback: first 2/3 of matching votes, then a second all-to-all round at 2/3
    free = [0.0]*cores; cnt = {'P': 0, 'S': 0}; t1 = kd1 = None
    for a, k_ in sorted(arr):
        i = min(range(cores), key=lambda j: free[j]); f = max(a, free[i]) + rng.choice(samples); free[i] = f
        cnt[k_] += 1
        if cnt[k_] >= QS: t1, kd1 = f, k_; break
    if t1 is None: NTO[0] += 1; return TO, 'S'
    arr2 = [(t1 + hop(pts[v], pts[o]), kd1) for v in range(n) if v not in silent]
    free = [0.0]*cores; c = 0
    for a, k_ in sorted(arr2):
        i = min(range(cores), key=lambda j: free[j]); f = max(a, free[i]) + rng.choice(samples); free[i] = f
        c += 1
        if c >= QS: NSLOW[0] += 1; return f, kd1
    return TO, 'S'
incl, order, spurious, tot = [], [], 0, 0
for _ in range(60):
    pts = []
    for _ in range(n):
        a = rng.uniform(0, 2*math.pi); r = R*math.sqrt(rng.random()); pts.append((r*math.cos(a), r*math.sin(a)))
    silent = set(rng.sample(range(n), b)); live = [i for i in range(n) if i not in silent]
    for _ in range(500):
        o = rng.choice(live); t0 = rng.uniform(0, slot); ti = to = None; base = t0
        while ti is None:
            leaders = rng.sample(range(n), K)
            res = [resolve(pts, (L if L not in silent else None), o, silent) for L in leaders]
            for L, (t, kd) in zip(leaders, res):
                if L not in silent: tot += 1; spurious += kd == 'S'
            certs = [j for j, (t, kd) in enumerate(res) if kd == 'P']
            if certs:
                ti = base + min(res[j][0] for j in certs)
                jstar = certs[0]; to = base + max(res[j][0] for j in range(jstar + 1))
            else:
                base += max(t for t, _ in res)   # all skipped: retry next slot after resolution
        incl.append(ti); order.append(to)
print(f"n={n} q={Q} cores={cores} stall={STALL} skip fb={FALLBACK} K={K} b={b} D={Dkm} dskip={DSKIP} seed={seed} incl_p99={pct(incl,.99):.3f} order_p50={pct(order,.5):.3f} "
      f"order_p99={pct(order,.99):.3f} order_p99.9={pct(order,.999):.3f} P(order<=1)={100*sum(x<=1 for x in order)/len(order):.2f}% "
      f"spurious_skip={100*spurious/max(tot,1):.2f}%")
_tot = NFAST[0] + NSLOW[0] + NTO[0]
print(f"n={n} stall={STALL} fallback-rate K={K} b={b} D={Dkm} dskip={DSKIP}: instances {_tot}, fast {100*NFAST[0]/_tot:.3f}%, slow fallback {100*NSLOW[0]/_tot:.3f}%, timeout {100*NTO[0]/_tot:.4f}%")
