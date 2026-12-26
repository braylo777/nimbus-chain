"""Monte Carlo: acknowledgement latency of the nimbus-core engine with quorum journal replication (paper §6.6).

Extends engine_mc.py (same verification, admission, matching and signing costs; 0.25 ms slots; latency-mode batching;
verification of slot s+1 pipelined with commit of slot s; durable flush F = 50 us, assumed). The commit stage now
waits for the local flush AND the a-th fastest of r replica acknowledgements (Pipeline::attach_replicas(r, a)):
  ack_i = RTT_i + transfer + F,  RTT_i = LogNormal(median 2*(c0 + d/v), sigma),
  v = 200 km/ms (light in fibre), c0 = 10 us stack cost per direction (assumed), sigma = 0.3 (as in §6.4),
  transfer = n * 207 B * 8 / 25 Gbps (order records; replicas on a 25 Gbps link, assumed).
Replicas sit at distance d km from the engine. Two engine designs:
  blocking  - as implemented in nimbus-core v0.8: the commit stage of slot s waits for the acks before slot s+1 commits,
              so the commit stage's service time includes the replication round trip;
  windowed  - proposed (not implemented): slot s is shipped when its journal write is issued and its receipts are
              released (in slot order) when its acks arrive, while slots s+1, s+2, ... commit meanwhile.
Output: largest arrival rate (entries/ms) with p99 <= 1 ms per (design, d, r, a); and the largest replica distance
meeting p99 <= 1 ms at a given load. Assumed parameters are labelled; no replicated deployment was measured.
"""
import json, math, random, sys
random.seed(11)
A = sys.argv[1] if len(sys.argv) > 1 else "."
sweep = json.load(open(f"{A}/engine_sig_sweep_1t.json"))
sizes = [r["n"] for r in sweep]
lp50 = [math.log(r["p50_us"]) for r in sweep]
lsig = [max(1e-3, math.log(r["p99_us"] / r["p50_us"]) / 2.326) for r in sweep]
V_KM_PER_US, C0, SIGMA, F, GBPS, REC = 0.2, 10.0, 0.3, 50.0, 25.0, 207

def interp(xs, ys, x):
    lx = [math.log(v) for v in xs]; t = math.log(x)
    if t <= lx[0]: return ys[0] + (ys[1] - ys[0]) / (lx[1] - lx[0]) * (t - lx[0])
    for i in range(len(lx) - 1):
        if t <= lx[i + 1]:
            w = (t - lx[i]) / (lx[i + 1] - lx[i]); return ys[i] * (1 - w) + ys[i + 1] * w
    return ys[-1] + (ys[-1] - ys[-2]) / (lx[-1] - lx[-2]) * (t - lx[-1])

def batch_cost(c):
    mu = interp(sizes, lp50, c); s = interp(sizes, lsig, c)
    return math.exp(random.gauss(mu, max(s, 1e-3)))

def poisson(l):
    L, k, p = math.exp(-l), 0, 1.0
    while True:
        p *= random.random()
        if p <= L: return k
        k += 1

def replica_wait(n, d_km, r, a):
    if a == 0: return 0.0
    med = 2 * (C0 + d_km / V_KM_PER_US)
    xfer = n * REC * 8 / (GBPS * 1e3)
    acks = sorted(med * math.exp(random.gauss(0, SIGMA)) + xfer + F for _ in range(r))
    return acks[a - 1]

def run(lam, k, d_km, r, a, windowed=False, D=250.0, slots=8000):
    lat, v_free, c_free, rel = [], 0.0, 0.0, 0.0
    for s in range(slots):
        t0 = s * D
        n = poisson(lam * D / 1000.0)
        arrivals = [t0 + random.random() * D for _ in range(n)]
        if n:
            chunks = min(k, n)  # latency mode, min_batch = 1
            c = math.ceil(n / chunks)
            v = max(batch_cost(c) for _ in range(chunks))
            rw = replica_wait(n, d_km, r, a)
            cm = 0.3 * n + max(F, 0.0 if windowed else rw, 2.2 * n) + 28.0
        else:
            v = cm = rw = 0.0
        v_end = max(t0 + D, v_free) + v; v_free = v_end
        start = max(v_end, c_free)
        c_free = start + cm
        # windowed: acks started when the journal write was issued; receipts wait for them, released in slot order
        done = max(c_free, start + 0.3 * n + rw) if windowed else c_free
        rel = max(rel, done)
        lat.extend(rel - x for x in arrivals)
    lat.sort()
    p99 = lat[min(len(lat) - 1, int(len(lat) * 0.99))] / 1000.0
    return p99, rel - slots * D < 50 * D

def frontier(args):
    windowed, k, d_km, r, a = args
    random.seed(hash(args) & 0xFFFFFFFF)
    lo, hi = 0.0, 1024.0
    for _ in range(10):
        mid = (lo + hi) / 2
        p99, st = run(mid, k, d_km, r, a, windowed)
        lo, hi = (mid, hi) if (st and p99 <= 1.0) else (lo, mid)
    return {"design": "windowed" if windowed else "blocking", "k": k, "km": d_km, "replicas": r, "need": a,
            "max_lambda_per_ms": round(lo, 1)}

def reach(args):
    windowed, k, lam, r, a = args
    random.seed(hash(args) & 0xFFFFFFFF)
    lo, hi = 0.0, 200.0
    for _ in range(9):
        mid = (lo + hi) / 2
        p99, st = run(lam, k, mid, r, a, windowed)
        lo, hi = (mid, hi) if (st and p99 <= 1.0) else (lo, mid)
    return {"design": "windowed" if windowed else "blocking", "k": k, "lambda_per_ms": lam, "replicas": r,
            "need": a, "max_km": round(lo, 1)}

if __name__ == "__main__":
    from multiprocessing import Pool
    CONFIGS = [(0, 0), (2, 1), (2, 2), (4, 3)]
    F_JOBS = [(w, k, d, r, a) for w in (False, True) for k in (16, 64) for d in (0.1, 5.0, 10.0, 20.0, 40.0, 60.0)
              for r, a in CONFIGS if not (w and r == 0)]
    R_JOBS = [(w, k, lam, r, a) for w in (False, True) for k in (16, 64) for lam in (50.0, 150.0)
              for r, a in CONFIGS[1:]]
    with Pool(3) as p:
        out = {"note": __doc__.strip(), "frontier": p.map(frontier, F_JOBS), "reach": p.map(reach, R_JOBS)}
    for row in out["frontier"] + out["reach"]: print(row)
    json.dump(out, open(f"{A}/replication_mc.json", "w"), indent=1)
