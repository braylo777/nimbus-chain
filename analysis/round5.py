import sys, math, random, time, hashlib, statistics
part = sys.argv[1]
rng = random.Random(55)

def ed_samples():
    from nacl.signing import SigningKey
    k = SigningKey.generate(); vk = k.verify_key; m = b'x' * 32; s = k.sign(m).signature
    out = []
    for _ in range(2000):
        t0 = time.perf_counter(); vk.verify(m, s); out.append((time.perf_counter() - t0) * 1000)
    return out

def ed_round(n_live, need, med, sig, samples, cores=4):
    if n_live < need: return float('inf')
    mu = math.log(med)
    arr = sorted(rng.lognormvariate(mu, sig) + rng.lognormvariate(mu, sig) for _ in range(n_live))
    free = [0.0] * cores; done = []
    for a in arr:
        i = min(range(cores), key=lambda j: free[j])
        f = max(a, free[i]) + rng.choice(samples); free[i] = f; done.append(f)
    done.sort(); return done[need - 1]

def finality(n, b, med, sig, samples, td=0.046):
    live = n - b
    fast = td + ed_round(live, math.ceil(0.8 * n), med, sig, samples)
    slow = td + ed_round(live, math.ceil(2 * n / 3), med, sig, samples) + ed_round(live, math.ceil(2 * n / 3), med, sig, samples)
    return min(fast, slow)

def pct(xs, q): xs = sorted(xs); return xs[min(int(q * len(xs)), len(xs) - 1)]

if part == "A":  # censorship: tx included at first honest-leader slot
    print("A f  E[delay] MC/exact  p99 slots MC/exact  p99 @32ms")
    for f in (0.10, 0.20, 1/3 - 1e-9):
        d = []
        for _ in range(200000):
            k = 1
            while rng.random() < f: k += 1
            d.append(k)
        p99mc = pct(d, 0.99); p99ex = math.ceil(math.log(0.01) / math.log(f))
        print(f"A {f:.2f} {statistics.mean(d):.3f}/{1/(1-f):.3f} {p99mc}/{p99ex} {p99mc*32}ms")

if part == "B":  # 1 ms architecture under Byzantine vote withholding
    s = ed_samples()
    print("B b/21  fast-cert %  p99 ms  mean ms")
    for b in (0, 2, 4, 5, 6):
        xs = [finality(21, b, 0.31, 0.3, s) for _ in range(8000)]
        print(f"B {b} {'yes' if 21-b>=17 else 'no'} {pct(xs,0.99):.3f} {statistics.mean(xs):.3f}")

if part == "C":  # end-to-end: uniform wait for next slot + finality
    s = ed_samples()
    print("C slot_ms  max one-way median  km  e2e p99")
    for slot in (0.1, 0.25, 0.5):
        lo, hi = 0.0005, 0.5
        for _ in range(18):
            mid = (lo + hi) / 2
            xs = [rng.uniform(0, slot) + finality(21, 0, mid, 0.3, s) for _ in range(2000)]
            if pct(xs, 0.99) <= 1.0: lo = mid
            else: hi = mid
        xs = [rng.uniform(0, slot) + finality(21, 0, lo, 0.3, s) for _ in range(10000)]
        print(f"C {slot} {lo:.4f} {lo*200:.1f} {pct(xs,0.99):.3f}")
    xs = [rng.uniform(0, 32) + finality(21, 0, 0.31, 0.3, s) for _ in range(10000)]
    print(f"C 32ms-slot baseline e2e p99 {pct(xs,0.99):.2f} ms mean {statistics.mean(xs):.2f}")

if part == "D":  # CvHP cost at NFS-sized modulus vs SHA-256
    p = random.getrandbits(3072) | (1 << 3071) | 1
    g, h = 2, 3
    N = 40; t0 = time.perf_counter()
    for _ in range(N):
        a, b = random.getrandbits(3071), random.getrandbits(3071)
        (pow(g, a, p) * pow(h, b, p)) % p
    cv = (time.perf_counter() - t0) / N
    cv_tp = (2 * 3071 / 8) / cv
    data = b'\x00' * (1 << 20); t0 = time.perf_counter()
    for _ in range(50): hashlib.sha256(data).digest()
    sha_tp = 50 * len(data) / (time.perf_counter() - t0)
    print(f"D CvHP-3072 {cv*1000:.2f} ms/call, {cv_tp/1e3:.2f} KB/s; SHA-256 {sha_tp/1e6:.0f} MB/s; ratio {sha_tp/cv_tp:,.0f}x")
