"""Monte Carlo: admission-to-receipt latency of the nimbus-core engine at 1 ms slots (paper §6.6).

Per slot of length D = 1 ms, N ~ Poisson(lambda*D) entries arrive uniformly in the slot. At slot end the engine:
  verify  — split into min(k, ceil(N/m)) batches, one per core (m = 16 as shipped in nimbus-sig, or m = 1: latency
            mode); batch cost sampled from the measured single-core batch sweep, sizes 1..4096
            (engine_sig_sweep_1t.json: p50/p99 per size -> lognormal per size, log-log interpolated);
  admit   — 0.3 us/entry (measured share in pipeline-bench);
  commit  — max(journal flush, match+receipts); flush sampled from measured group commits (engine_fsync_us.json,
            this VM) or a fixed device-flush time F (sweep; an assumption, labelled); match+receipts 2.2 us/entry;
  sign    — one Ed25519 checkpoint signature, 28 us.
Slots are served in order (a slot cannot start before the previous finishes). Latency of an entry = receipt time -
arrival time. Output: p50/p99 latency and whether the queue is stable, per (lambda, k, flush model).
"""
import json, math, random, sys
random.seed(7)
A = sys.argv[1] if len(sys.argv) > 1 else "."
sweep = json.load(open(f"{A}/engine_sig_sweep_1t.json"))
fsync = json.load(open(f"{A}/engine_fsync_us.json"))
sizes = [r["n"] for r in sweep]
lp50 = [math.log(r["p50_us"]) for r in sweep]
lsig = [max(1e-3, math.log(r["p99_us"] / r["p50_us"]) / 2.326) for r in sweep]

def interp(xs, ys, x):
    lx = [math.log(v) for v in xs]; t = math.log(x)
    if t <= lx[0]: return ys[0] + (ys[1] - ys[0]) / (lx[1] - lx[0]) * (t - lx[0])
    for i in range(len(lx) - 1):
        if t <= lx[i + 1]:
            w = (t - lx[i]) / (lx[i + 1] - lx[i]); return ys[i] * (1 - w) + ys[i + 1] * w
    return ys[-1] + (ys[-1] - ys[-2]) / (lx[-1] - lx[-2]) * (t - lx[-1])

def batch_cost(c):
    if c == 0: return 0.0
    mu = interp(sizes, lp50, c); s = interp(sizes, lsig, c)
    return math.exp(random.gauss(mu, max(s, 1e-3)))

def poisson(l):
    L, k, p = math.exp(-l), 0, 1.0
    while True:
        p *= random.random()
        if p <= L: return k
        k += 1

def run(lam_per_ms, k, flush, slots=20000, D=1000.0, m=16, piped=False):
    free_at, lat = 0.0, []
    v_free = c_free = 0.0  # pipelined: verification of slot s+1 overlaps commit of slot s (two-stage tandem)
    for s in range(slots):
        t0 = s * D
        n = poisson(lam_per_ms * D / 1000.0)
        arrivals = [t0 + random.random() * D for _ in range(n)]
        if n:
            chunks = min(k, math.ceil(n / m))
            c = math.ceil(n / chunks)
            v = max(batch_cost(c) for _ in range(chunks))
            j = random.choice(fsync) if flush is None else flush
            cm = 0.3 * n + max(j, 2.2 * n) + 28.0
        else:
            v = cm = 0.0
        if piped:
            v_end = max(t0 + D, v_free) + v; v_free = v_end
            c_free = max(v_end, c_free) + cm; free_at = c_free
        else:
            free_at = max(t0 + D, free_at) + v + cm
        lat.extend(free_at - a for a in arrivals)
    lat.sort()
    q = lambda f: lat[min(len(lat) - 1, int(len(lat) * f))] / 1000.0
    stable = free_at - slots * D < 50 * D
    return q(0.5), q(0.99), stable

out = {"note": "latency in ms; costs: this 4-vCPU VM's single-core batch verification, 0.3 us/entry admission, 2.2 us/entry matching+receipts, 28 us checkpoint signature; device-flush rows are assumptions; pipelined = verification of slot s+1 overlaps commit of slot s (two-stage tandem, verification and commit on separate resources)", "grid": [], "frontier": []}
FLUSH = [("VM group commit (measured)", None), ("device flush 50 us (assumed)", 50.0), ("device flush 20 us (assumed)", 20.0)]
def frontier(target, D, flush_label, flush, m, k, piped):
    lo, hi = 0.0, 2048.0
    for _ in range(11):
        mid = (lo + hi) / 2
        p50, p99, st = run(mid, k, flush, slots=int(2000 * 1000 / D), D=D, m=m, piped=piped)
        lo, hi = (mid, hi) if (st and p99 <= target) else (lo, mid)
    row = {"target_p99_ms": target, "slot_ms": D / 1000, "flush": flush_label, "min_batch": m, "k": k,
           "pipelined": piped, "max_lambda_per_ms": round(lo, 1)}
    out["frontier"].append(row); print(row, flush=True)
for target in (1.0, 2.0):
    for D in (250.0, 1000.0):
        for flush_label, flush in FLUSH:
            for m in (16, 1):
                for k in (4, 16, 64):
                    frontier(target, D, flush_label, flush, m, k, False)
for D in (250.0, 125.0):
    for flush_label, flush in FLUSH[1:]:
        for k in (4, 16, 64):
            frontier(1.0, D, flush_label, flush, 1, k, True)
json.dump(out, open(f"{A}/engine_mc.json", "w"), indent=1)
