"""Certifier retention window (nimbus-bridge v0.15): how many slots W a certifier must keep so that a quorum
co-signs every checkpoint before it is pruned, and what that costs in memory.

A checkpoint is co-signed eagerly, right after release; a certificate, once assembled, verifies without the certifiers,
so W bounds only the collection time. Certifier i's co-signature arrives X_i = 2·d/v + R_i + C_i after release:
 R — the replica's durable write: this host's measured group-commit flushes (engine_fsync_us.json, 2,000 samples),
     body resampled, tail above the 95th percentile replaced by a Pareto tail fitted by the Hill estimator (assumed
     shape beyond the data);
 C — Certifier::certify (operator-signature check, fsynced record, Ed25519 signature): lognormal fitted to the
     measured p50 / p99 (certify_bench.json, median of the runs);
 d — certifier distance (fibre, v = 200 km/ms), 0 or 1,000 km.
The quorum is complete at T = the q-th smallest X_i of n; it misses iff T > W·Δ. With p(t) = P(X > t),
P(T > t) = P(Bin(n, 1 − p(t)) < q), computed exactly from p(t), which is estimated from 10⁷ draws of X; a direct
simulation of n-tuples checks the formula. Memory: 472 B per retained slot (certify-mem, measured).
"""
import json, math, random, sys
import numpy as np
A = sys.argv[1] if len(sys.argv) > 1 else "."
rng = np.random.default_rng(15)
fs = np.sort(np.array(json.load(open(f"{A}/engine_fsync_us.json")), dtype=float))
k = int(0.05 * len(fs)); u = fs[-k - 1]                          # threshold: 95th percentile
alpha = 1.0 / np.mean(np.log(fs[-k:] / u))                       # Hill estimator on the top 5 %
cb = json.load(open(f"{A}/certify_bench.json"))["runs"]
p50 = float(np.median([r["certify_p50_us"] for r in cb])); p99 = float(np.median([r["certify_p99_us"] for r in cb]))
mu, sig = math.log(p50), (math.log(p99) - math.log(p50)) / 2.3263
BYTES = 472.4
N = 10_000_000

def draw_R(m):
    body = rng.choice(fs[: len(fs) - k], size=m)
    tail = u * (1 - rng.random(m)) ** (-1 / alpha)               # Pareto(α) above u
    return np.where(rng.random(m) < 0.95, body, tail)
def draw_X(m, d_km):
    return 2 * d_km / 200 * 1000 + draw_R(m) + rng.lognormal(mu, sig, m)   # µs

def p_late(xs_sorted, t):
    return 1 - np.searchsorted(xs_sorted, t, side="right") / len(xs_sorted)
def p_miss(p, n, q):
    # quorum misses iff fewer than q of n arrive in time: P(Bin(n, 1 − p) < q)
    return sum(math.comb(n, j) * (1 - p) ** j * p ** (n - j) for j in range(q))

out = {"note": __doc__.strip(), "hill_alpha": round(float(alpha), 2), "tail_threshold_us": float(u),
       "certify_lognormal": {"p50_us": p50, "p99_us": p99}, "bytes_per_slot": BYTES, "rows": [], "check": []}
for d in (0, 1000):
    xs = np.sort(draw_X(N, d))
    for (n, q) in ((4, 3), (7, 5), (21, 15)):
        for target in (1e-6, 1e-9):
            for slot_ms in (0.25, 1.0):
                W = 1
                # p(t) resolution is 1/N; beyond the sample maximum p is taken as 1/N (conservative)
                while p_miss(max(p_late(xs, W * slot_ms * 1000), 1 / N), n, q) > target:
                    W *= 2
                lo, hi = W // 2, W
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    if p_miss(max(p_late(xs, mid * slot_ms * 1000), 1 / N), n, q) > target: lo = mid
                    else: hi = mid
                W = hi if W > 1 else 1
                out["rows"].append({"distance_km": d, "n": n, "q": q, "target": target, "slot_ms": slot_ms,
                                    "W_slots": int(W), "window_ms": W * slot_ms, "memory_kb": round(W * BYTES / 1024, 1)})
    # direct check of the binomial formula: simulate n-tuples, compare at a window where the miss rate is ≈ 1e-3
    n, q = 4, 3
    t = float(np.quantile(xs, 1 - 0.018))
    M = 2_000_000
    T = np.sort(draw_X(M * n, d).reshape(M, n), axis=1)[:, q - 1]
    out["check"].append({"distance_km": d, "n": n, "q": q, "t_us": round(t, 1),
                         "formula": p_miss(p_late(xs, t), n, q), "simulated": float(np.mean(T > t)), "tuples": M})
for r in out["rows"]: print(r)
for c in out["check"]: print(c)
print("alpha", out["hill_alpha"], "u", u, "certify", p50, p99)
json.dump(out, open(f"{A}/retention_mc.json", "w"), indent=1)
