import sys, math, random, time, hashlib, statistics, json, os
part = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.environ.get("NIMBUS_SAMPLES", os.path.join(HERE, "ed25519_samples.json"))
rng = random.Random(606)

def pct(xs, q): xs = sorted(xs); return xs[min(int(q * len(xs)), len(xs) - 1)]

if part == "measure":  # isolated Ed25519 timing, saved for the other parts
    from nacl.signing import SigningKey
    k = SigningKey.generate(); vk = k.verify_key; m = b'x' * 32; s = k.sign(m).signature
    out = []
    for _ in range(5000):
        t0 = time.perf_counter(); vk.verify(m, s); out.append((time.perf_counter() - t0) * 1000)
    json.dump(out, open(SAMPLES, "w"))
    print(f"measure median {statistics.median(out):.4f} ms p99 {pct(out,0.99):.4f} ms")
    sys.exit()

samples = json.load(open(SAMPLES))

def round_time(stakes, thresh, med, sig, cores):
    """Stake-weighted on-arrival Ed25519 verification; time at which verified stake >= thresh."""
    mu = math.log(med)
    arr = sorted((rng.lognormvariate(mu, sig) + rng.lognormvariate(mu, sig), s) for s in stakes)
    free = [0.0] * cores; done = []
    for a, st in arr:
        i = min(range(cores), key=lambda j: free[j])
        f = max(a, free[i]) + rng.choice(samples); free[i] = f; done.append((f, st))
    done.sort(); acc = 0.0
    for f, st in done:
        acc += st
        if acc >= thresh - 1e-12: return f
    return float('inf')

def finality(stakes, med, sig=0.3, cores=8, td=0.046):
    fast = td + round_time(stakes, 0.8, med, sig, cores)
    slow = td + round_time(stakes, 2/3, med, sig, cores) + round_time(stakes, 2/3, med, sig, cores)
    return min(fast, slow)

def threshold(stakes, cores=8, trials=1500, iters=16):
    lo, hi = 0.0005, 0.6
    floor = pct([finality(stakes, 0.0005, cores=cores) for _ in range(1500)], 0.99)
    if floor > 1.0: return None, floor
    for _ in range(iters):
        mid = (lo + hi) / 2
        if pct([finality(stakes, mid, cores=cores) for _ in range(trials)], 0.99) <= 1.0: lo = mid
        else: hi = mid
    return lo, floor

if part == "scale":  # validator count vs 1 ms distance budget
    n = int(sys.argv[2]); cores = int(sys.argv[3])
    st = [1 / n] * n
    thr, floor = threshold(st, cores=cores)
    km = "infeasible" if thr is None else f"{thr*200:.1f}"
    print(f"scale n={n} cores={cores} floor={floor:.3f} oneway={thr if thr is None else round(thr,4)} km={km}")

if part == "skew":  # Zipf stake skew: decentralization vs latency
    s_exp = float(sys.argv[2]); n = 21
    w = [1 / (i + 1) ** s_exp for i in range(n)]; tot = sum(w); st = [x / tot for x in w]
    def nak(frac):
        acc = 0
        for i, x in enumerate(sorted(st, reverse=True)):
            acc += x
            if acc > frac: return i + 1
    xs = [finality(st, 0.31) for _ in range(8000)]
    thr, floor = threshold(st)
    print(f"skew s={s_exp} top1={max(st)*100:.1f}% nak_safety(>1/3)={nak(1/3)} nak_fast(>1/5)={nak(1/5)} "
          f"p99@0.31ms={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f} km={'inf' if thr is None else round(thr*200,1)}")

if part == "merkle":  # Lemma 9 as an executable extractor + birthday scaling
    def H(k, b): return hashlib.sha256(b).digest()[:k // 8] if k % 8 == 0 else \
        (int.from_bytes(hashlib.sha256(b).digest()[:4], 'big') >> (32 - k)).to_bytes(4, 'big')
    def tree(k, leaves):
        levels = [[H(k, b'L' + x) for x in leaves]]
        while len(levels[-1]) > 1:
            L = levels[-1]; levels.append([H(k, b'N' + L[i] + L[i + 1]) for i in range(0, len(L), 2)])
        return levels
    def extract(k, A, B):
        """Lemma 9: follow the path to the first differing leaf; the first node on it whose
        child-concatenation differs while its hash matches is an H-collision (else the leaf is)."""
        ta, tb = tree(k, A), tree(k, B)
        d = next(j for j in range(len(A)) if A[j] != B[j])
        for lvl in range(len(ta) - 1, 0, -1):
            node = d >> lvl
            la, lb = ta[lvl - 1], tb[lvl - 1]
            ia, ib = la[2*node] + la[2*node+1], lb[2*node] + lb[2*node+1]
            if ia != ib:
                return b'N' + ia, b'N' + ib
        return b'L' + A[d], b'L' + B[d]
    print("merkle k_bits trials_to_root_collision sqrt(2^k) extractor_ok")
    for k in (16, 20, 24):
        runs = []; ok = 0
        for rep in range(20 if k < 24 else 8):
            seen = {}; t = 0
            while True:
                t += 1
                leaves = [rng.getrandbits(64).to_bytes(8, 'big') for _ in range(8)]
                r = tree(k, leaves)[-1][0]
                if r in seen and seen[r] != leaves:
                    x, y = extract(k, seen[r], leaves)
                    if x != y and H(k, x) == H(k, y): ok += 1
                    break
                seen[r] = leaves
            runs.append(t)
        print(f"merkle {k} {statistics.mean(runs):.0f} {math.sqrt(2**k):.0f} {ok}/{len(runs)}")
    # concrete security of Theorem A with SHA-256 / BLAKE2b-256
    slots = 9.86e8 * 10; honest_hashes = slots * 8192
    for lg_adv in (64, 80, 100):
        q = 2**lg_adv + honest_hashes
        adv = q * q / 2**257
        print(f"concrete adversary 2^{lg_adv} hashes -> collision prob <= 2^{math.log2(adv):.1f}")
    print(f"concrete honest hashes over 10 years ≈ 2^{math.log2(honest_hashes):.1f}")

if part == "ci":  # seed-to-seed variability of the headline threshold (n=21, 4 cores, 100 GbE)
    seed = int(sys.argv[2]); rng.seed(seed)
    thr, floor = threshold([1/21]*21, cores=4)
    xs = [finality([1/21]*21, thr, cores=4) for _ in range(20000)]
    print(f"ci seed={seed} oneway={thr:.4f} km={thr*200:.1f} floor={floor:.3f} p99={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f}")

if part == "merkle_ds":  # depth-confusion attack on the §3.1 Merkle definition, and the RFC 6962 fix
    H = lambda b: hashlib.sha256(b).digest()
    def root(leaves, ds):
        lvl = [H((b'\x00' if ds else b'') + e) for e in leaves]
        while len(lvl) > 1:
            lvl = [H((b'\x01' if ds else b'') + lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]
        return lvl[0]
    trials = 10000; hit_plain = hit_ds = 0; split_plain = 0
    for _ in range(trials):
        B = [rng.getrandbits(8 * 40).to_bytes(40, 'big') for _ in range(4)]      # 4 ops, 40-byte encodings
        d = [H(e) for e in B]                                                  # plain leaf digests
        B2 = [d[0] + d[1], d[2] + d[3]]                                        # 2 "ops": 64-byte strings (≤ ℓ = 96 B)
        hit_plain += (B2 != B and root(B2, False) == root(B, False))
        dd = [H(b'\x00' + e) for e in B]
        B2ds = [dd[0] + dd[1], dd[2] + dd[3]]
        hit_ds += (root(B2ds, True) == root(B, True))
        # variant: raw, unhashed variable-length leaves -> split-point ambiguity in a||b
        a, b = B[0], B[1]
        a2, b2 = a[:-1], a[-1:] + b
        split_plain += (H(a + b) == H(a2 + b2) and (a2, b2) != (a, b))
    print(f"merkle_ds trials={trials} depth_confusion_plain={hit_plain} depth_confusion_domain_separated={hit_ds} "
          f"split_ambiguity_unhashed={split_plain}")

if part == "pipe":  # pipelined slots: out-of-order certificates and in-order commit
    slot = float(sys.argv[2]); st = [1/21]*21
    def run(ow, N, cores=4):
        c = [j * slot + finality(st, ow, cores=cores) for j in range(N)]
        reorder = sum(1 for j in range(N - 1) if c[j + 1] < c[j]) / (N - 1)
        C, m = [], -1.0
        for x in c: m = max(m, x); C.append(m)
        ind, ino = [], []
        for _ in range(N):
            a = rng.uniform(0, (N - 2) * slot); j = math.ceil(a / slot)
            ind.append(c[j] - a); ino.append(C[j] - a)
        inflight = statistics.mean(c[j] - j * slot for j in range(N)) / slot
        return reorder, pct(ind, 0.99), pct(ino, 0.99), inflight
    base = {0.25: 0.181, 0.1: 0.256}[slot]
    r, p_ind, p_ino, fl = run(base, 30000)
    lo, hi = 0.0005, base
    for _ in range(13):
        mid = (lo + hi) / 2
        if run(mid, 12000)[2] <= 1.0: lo = mid
        else: hi = mid
    r2, p_ind2, p_ino2, fl2 = run(lo, 30000)
    print(f"pipe slot={slot} at_ow={base}: inflight={fl:.1f} reorder={r*100:.1f}% p99_indep={p_ind:.3f} p99_inorder={p_ino:.3f} | "
          f"inorder_threshold_ow={lo:.4f} km={lo*200:.1f} p99_inorder={p_ino2:.3f} reorder={r2*100:.1f}%")

if part == "pipe2":  # uncapped e2e thresholds, independent vs in-order commit, isolated service times
    slot = float(sys.argv[2]); st = [1/21]*21
    def run(ow, N):
        c = [j * slot + finality(st, ow, cores=4) for j in range(N)]
        C, m = [], -1.0
        for x in c: m = max(m, x); C.append(m)
        ind, ino = [], []
        for _ in range(N):
            a = rng.uniform(0, (N - 2) * slot); j = math.ceil(a / slot)
            ind.append(c[j] - a); ino.append(C[j] - a)
        reorder = sum(1 for j in range(N - 1) if c[j + 1] < c[j]) / (N - 1)
        return pct(ind, 0.99), pct(ino, 0.99), reorder, statistics.mean(c[j] - j*slot for j in range(N)) / slot
    res = {}
    for mode in (0, 1):
        lo, hi = 0.0005, 0.6
        if run(lo, 6000)[mode] > 1.0: res[mode] = None; continue
        for _ in range(14):
            mid = (lo + hi) / 2
            if run(mid, 10000)[mode] <= 1.0: lo = mid
            else: hi = mid
        res[mode] = lo
    for mode, name in ((0, "indep"), (1, "inorder")):
        ow = res[mode]
        if ow is None: print(f"pipe2 slot={slot} {name} infeasible"); continue
        p_ind, p_ino, r, fl = run(ow, 30000)
        print(f"pipe2 slot={slot} {name} ow={ow:.4f} km={ow*200:.1f} p99_indep={p_ind:.3f} p99_inorder={p_ino:.3f} reorder={r*100:.2f}% inflight={fl:.1f}")

if part == "attack2":
    st = [1/21]*21
    for b in (0, 2, 4, 5, 6):
        live = [1/21]*(21-b)
        xs = [finality(live, 0.313, cores=4) for _ in range(10000)]
        print(f"attack2 b={b} p99={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f}")

if part == "tolerant":  # distance budget for p99 <= 1 ms with b validators withholding
    b = int(sys.argv[2]); live = [1/21]*(21-b)
    lo, hi = 0.0005, 0.6
    for _ in range(15):
        mid = (lo + hi) / 2
        if pct([finality(live, mid, cores=4) for _ in range(2500)], 0.99) <= 1.0: lo = mid
        else: hi = mid
    xs = [finality(live, lo, cores=4) for _ in range(15000)]
    print(f"tolerant b={b} ow={lo:.4f} km={lo*200:.1f} p99={pct(xs,0.99):.3f}")

if part == "timeout":  # expected per-slot latency vs timeout, at the 62.6 km operating point
    st = [1/21]*21
    xs = sorted(finality(st, 0.313, cores=4) for _ in range(100000))
    mean_fin = statistics.mean(xs)
    rec = mean_fin  # recovery: one TC round + one certified proposal ~ one more t_fin
    print("timeout Delta_to  P(spurious)  E[cost] beta=0  beta=0.19(f/n, f=4)")
    best = {}
    for d in (0.9, 1.0, 1.1, 1.2, 1.3, 1.5, 2.0, 3.0):
        sp = sum(1 for x in xs if x > d) / len(xs)
        honest = statistics.mean([x if x <= d else d + rec for x in xs])
        for beta in (0.0, 0.19):
            best.setdefault(beta, []).append(((1-beta)*honest + beta*(d + rec), d))
        print(f"timeout {d:.1f} {sp*100:.3f}% {honest:.3f} {(0.81*honest+0.19*(d+rec)):.3f}")
    for beta, v in best.items(): print(f"timeout optimum beta={beta}: Delta_to={min(v)[1]} E={min(v)[0]:.3f}")
    print(f"timeout p99={pct(xs,0.99):.3f} p99.9={pct(xs,0.999):.3f} max={xs[-1]:.3f} mean={mean_fin:.3f}")

if part == "sigma":
    sg = float(sys.argv[2]); st = [1/21]*21
    lo, hi = 0.0005, 0.6
    for _ in range(15):
        mid = (lo + hi) / 2
        if pct([finality(st, mid, sig=sg, cores=4) for _ in range(2500)], 0.99) <= 1.0: lo = mid
        else: hi = mid
    xs = [finality(st, lo, sig=sg, cores=4) for _ in range(15000)]
    print(f"sigma {sg} ow={lo:.4f} km={lo*200:.1f} p99={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f}")

if part == "mbudget":
    extra = float(sys.argv[2]); st = [1/21]*21
    lo, hi = 0.0005, 0.6
    for _ in range(15):
        mid = (lo + hi) / 2
        if pct([finality(st, mid, cores=4, td=0.046+extra) for _ in range(2500)], 0.99) <= 1.0: lo = mid
        else: hi = mid
    xs = [finality(st, lo, cores=4, td=0.046+extra) for _ in range(15000)]
    print(f"mbudget extra={extra} ow={lo:.4f} km={lo*200:.1f} p99={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f}")

if part == "joint":  # distance budget with b withholders AND critical-path Merkle hashing
    b = int(sys.argv[2]); extra = float(sys.argv[3]); live = [1/21]*(21-b)
    if len(sys.argv) > 4: rng.seed(int(sys.argv[4]))
    if 21 - b < math.ceil(0.8*21 - 1e-9):  # fast path unavailable; slow path only
        pass
    lo, hi = 0.0005, 0.6
    for _ in range(15):
        mid = (lo + hi) / 2
        if pct([finality(live, mid, cores=4, td=0.046+extra) for _ in range(2500)], 0.99) <= 1.0: lo = mid
        else: hi = mid
    xs = [finality(live, lo, cores=4, td=0.046+extra) for _ in range(15000)]
    print(f"joint b={b} extra={extra} ow={lo:.4f} km={lo*200:.1f} p99={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f}")

if part == "vcores":  # distance budget vs signature-verification cores, streaming Merkle roots (extra 0.003 ms)
    b = int(sys.argv[2]); cores = int(sys.argv[3]); live = [1/21]*(21-b)
    lo, hi = 0.0005, 0.6
    for _ in range(15):
        mid = (lo + hi) / 2
        if pct([finality(live, mid, cores=cores, td=0.049) for _ in range(2500)], 0.99) <= 1.0: lo = mid
        else: hi = mid
    xs = [finality(live, lo, cores=cores, td=0.049) for _ in range(15000)]
    print(f"vcores b={b} k={cores} ow={lo:.4f} km={lo*200:.1f} p99={pct(xs,0.99):.3f} mean={statistics.mean(xs):.3f}")

if part == "geo":  # heterogeneous geometry: n validators uniform in a disk (or on its boundary circle) of radius R
    shape = sys.argv[2]; n = 21; cores = 4; td = 0.049; sig = 0.3
    if len(sys.argv) > 3: rng.seed(int(sys.argv[3]))
    c0 = float(sys.argv[4]) if len(sys.argv) > 4 else 0.0  # fixed per-hop NIC+switch latency (ms)
    def place(R):
        pts = []
        for _ in range(n):
            if shape == "circle": a = rng.uniform(0, 2*math.pi); r = R
            else: a = rng.uniform(0, 2*math.pi); r = R * math.sqrt(rng.random())
            pts.append((r*math.cos(a), r*math.sin(a)))
        return pts
    def one_round(pts, L, o, thresh):
        arr = []
        for i, p in enumerate(pts):
            d1 = math.dist(pts[L], p) / 200 + 1e-4; d2 = math.dist(p, pts[o]) / 200 + 1e-4
            arr.append(2*c0 + rng.lognormvariate(math.log(d1), sig) + rng.lognormvariate(math.log(d2), sig))
        arr.sort(); free = [0.0]*cores; done = []
        for a in arr:
            i = min(range(cores), key=lambda j: free[j]); f = max(a, free[i]) + rng.choice(samples); free[i] = f; done.append(f)
        done.sort(); return done[math.ceil(thresh*n - 1e-9) - 1]
    def fin(pts):
        L = rng.randrange(n); o = rng.randrange(n)
        fast = td + one_round(pts, L, o, 0.8)
        slow = td + one_round(pts, L, o, 2/3) + one_round(pts, L, o, 2/3)
        return min(fast, slow)
    def p99(R, trials, layouts=50):
        xs = []
        for _ in range(layouts):
            pts = place(R); xs += [fin(pts) for _ in range(trials // layouts)]
        return pct(xs, 0.99), statistics.mean(xs)
    lo, hi = 1.0, 200.0
    for _ in range(12):
        mid = (lo + hi) / 2
        if p99(mid, 2500)[0] <= 1.0: lo = mid
        else: hi = mid
    q99, mu = p99(lo, 15000)
    print(f"geo {shape} c0={c0} R={lo:.1f} km diameter={2*lo:.1f} km p99={q99:.3f} mean={mu:.3f}")

if part == "ref":  # integrated reference design: metro disk, c0 per hop, SHA-384 streaming tail, b silent, slot wait
    b = int(sys.argv[2]); slot = float(sys.argv[3]); seed = int(sys.argv[4]); rng.seed(seed)
    n = int(sys.argv[5]) if len(sys.argv) > 5 else 21; cores = int(sys.argv[6]) if len(sys.argv) > 6 else 4; c0 = 0.005; td = 0.046 + 0.0052; sig = 0.3
    def place(R):
        pts = []
        for _ in range(n):
            a = rng.uniform(0, 2*math.pi); r = R*math.sqrt(rng.random()); pts.append((r*math.cos(a), r*math.sin(a)))
        return pts
    def one_round(pts, L, o, thresh, silent):
        arr = []
        for i, p in enumerate(pts):
            if i in silent: continue
            d1 = math.dist(pts[L], p)/200 + 1e-4; d2 = math.dist(p, pts[o])/200 + 1e-4
            arr.append(2*c0 + rng.lognormvariate(math.log(d1), sig) + rng.lognormvariate(math.log(d2), sig))
        arr.sort(); free = [0.0]*cores; done = []
        for a in arr:
            i = min(range(cores), key=lambda j: free[j]); f = max(a, free[i]) + rng.choice(samples); free[i] = f; done.append(f)
        done.sort(); need = math.ceil(thresh*n - 1e-9)
        return done[need-1] if need <= len(done) else float('inf')
    def e2e(pts, silent):
        live = [i for i in range(n) if i not in silent]
        L = rng.choice(live); o = rng.choice(live)
        fast = td + one_round(pts, L, o, 0.8, silent)
        slow = td + one_round(pts, L, o, 2/3, silent) + one_round(pts, L, o, 2/3, silent)
        return rng.uniform(0, slot) + min(fast, slow)
    def p99(R, trials, layouts=50):
        xs = []
        for _ in range(layouts):
            pts = place(R); silent = set(rng.sample(range(n), b))
            xs += [e2e(pts, silent) for _ in range(trials // layouts)]
        return pct(xs, 0.99), statistics.mean(xs)
    lo, hi = 0.5, 200.0
    if p99(lo, 2500)[0] > 1.0: print(f"ref n={n} k={cores} b={b} slot={slot} infeasible"); sys.exit()
    for _ in range(12):
        mid = (lo + hi)/2
        if p99(mid, 2500)[0] <= 1.0: lo = mid
        else: hi = mid
    q, mu = p99(lo, 15000)
    print(f"ref n={n} k={cores} b={b} slot={slot} seed={seed} diameter={2*lo:.1f} km p99={q:.3f} mean={mu:.3f}")

if part == "sites":  # correlated failure: validators co-located in D data centres in a metro disk; largest site down
    D = int(sys.argv[2]); slot = float(sys.argv[3]); seed = int(sys.argv[4]); down = int(sys.argv[5]); rng.seed(seed)
    n = 21; cores = 4; c0 = 0.005; td = 0.046 + 0.0052; sig = 0.3
    site_of = [i % D for i in range(n)]            # round robin: site 0 is (one of) the largest
    silent = {i for i in range(n) if site_of[i] == 0} if down else set()
    def place(R):
        sp = []
        for _ in range(D):
            a = rng.uniform(0, 2*math.pi); r = R*math.sqrt(rng.random()); sp.append((r*math.cos(a), r*math.sin(a)))
        return [(sp[site_of[i]][0] + rng.uniform(-0.1, 0.1), sp[site_of[i]][1] + rng.uniform(-0.1, 0.1)) for i in range(n)]
    def one_round(pts, L, o, thresh):
        arr = []
        for i, p in enumerate(pts):
            if i in silent: continue
            d1 = math.dist(pts[L], p)/200 + 1e-4; d2 = math.dist(p, pts[o])/200 + 1e-4
            arr.append(2*c0 + rng.lognormvariate(math.log(d1), sig) + rng.lognormvariate(math.log(d2), sig))
        arr.sort(); free = [0.0]*cores; done = []
        for a in arr:
            i = min(range(cores), key=lambda j: free[j]); f = max(a, free[i]) + rng.choice(samples); free[i] = f; done.append(f)
        done.sort(); need = math.ceil(thresh*n - 1e-9)
        return done[need-1] if need <= len(done) else float('inf')
    def e2e(pts):
        live = [i for i in range(n) if i not in silent]; L = rng.choice(live); o = rng.choice(live)
        fast = td + one_round(pts, L, o, 0.8)
        slow = td + one_round(pts, L, o, 2/3) + one_round(pts, L, o, 2/3)
        return rng.uniform(0, slot) + min(fast, slow)
    def p99(R, trials, layouts=50):
        xs = []
        for _ in range(layouts):
            pts = place(R); xs += [e2e(pts) for _ in range(trials // layouts)]
        return pct(xs, 0.99), statistics.mean(xs)
    tag = f"sites D={D} down={down} slot={slot} seed={seed} lost={len(silent)}"
    if p99(0.5, 2500)[0] > 1.0: print(f"{tag} infeasible p99@1km={p99(0.5, 5000)[0]:.3f}"); sys.exit()
    lo, hi = 0.5, 200.0
    for _ in range(12):
        mid = (lo + hi)/2
        if p99(mid, 2500)[0] <= 1.0: lo = mid
        else: hi = mid
    q, mu = p99(lo, 15000)
    print(f"{tag} diameter={2*lo:.1f} km p99={q:.3f} mean={mu:.3f}")

if part == "mcp":  # k concurrent proposers per slot; b crashed validators (silent, and dead as leaders)
    K = int(sys.argv[2]); b = int(sys.argv[3]); Dkm = float(sys.argv[4]); seed = int(sys.argv[5]); rng.seed(seed)
    slot = 0.25; n = 21; c0 = 0.005; td = 0.046 + 0.0052; sig = 0.3; TO = 1.05  # Delta_to (Cor. N1)
    prov = len(sys.argv) > 6 and sys.argv[6] == 'prov'; cores = 4*K if prov else 4; tdk = td if prov else td*K
    R = Dkm / 2
    def place():
        pts = []
        for _ in range(n):
            a = rng.uniform(0, 2*math.pi); r = R*math.sqrt(rng.random()); pts.append((r*math.cos(a), r*math.sin(a)))
        return pts
    def one_round(pts, L, o, thresh, silent, load):
        arr = []
        for i, p in enumerate(pts):
            if i in silent: continue
            d1 = math.dist(pts[L], p)/200 + 1e-4; d2 = math.dist(p, pts[o])/200 + 1e-4
            arr.append(2*c0 + rng.lognormvariate(math.log(d1), sig) + rng.lognormvariate(math.log(d2), sig))
        arr.sort(); free = [0.0]*cores; done = []
        for a in arr:  # K proposals per slot share the verification cores: K votes per validator
            for _ in range(load):
                i = min(range(cores), key=lambda j: free[j]); f = max(a, free[i]) + rng.choice(samples); free[i] = f
            done.append(f)
        done.sort(); need = math.ceil(thresh*n - 1e-9)
        return done[need-1] if need <= len(done) else float('inf')
    def fin(pts, L, o, silent):
        fast = tdk + one_round(pts, L, o, 0.8, silent, K)
        slow = tdk + one_round(pts, L, o, 2/3, silent, K) + one_round(pts, L, o, 2/3, silent, K)
        return min(fast, slow)
    xs = []
    for _ in range(60):
        pts = place(); silent = set(rng.sample(range(n), b)); live = [i for i in range(n) if i not in silent]
        for _ in range(500):
            o = rng.choice(live); w = rng.uniform(0, slot); t = w
            while True:
                leaders = rng.sample(range(n), K)
                ok = [L for L in leaders if L not in silent]
                if ok: t += min(fin(pts, L, o, silent) for L in ok); break
                t += TO   # all K leaders dead: timeout, retry next slot
            xs.append(t)
    xs.sort()
    frac = sum(1 for x in xs if x <= 1.0) / len(xs)
    print(f"mcp K={K} prov={prov} b={b} D={Dkm} seed={seed} p50={pct(xs,.5):.3f} p90={pct(xs,.9):.3f} p99={pct(xs,.99):.3f} p99.9={pct(xs,.999):.3f} P(<=1ms)={frac*100:.2f}%")
