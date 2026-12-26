"""Engine snapshot stall versus the 1 ms acknowledgement budget (nimbus-pipeline v0.17).

An engine that snapshots itself pauses for S = e·M every K slots (e: measured encode time per MB of snapshot,
recovery_bench.json; M: snapshot size). Slots of Δ = 0.25 ms arrive at a single server whose service time per slot
is lognormal with mean ρ·Δ and coefficient of variation 0.3 (assumed); waits follow the Lindley recursion
W' = max(0, W + s − Δ); a slot's latency is W + s (+ S for the slot that pays the stall). Reported: the fraction of
slots with latency > 1 ms, and the smallest K (powers of two) that keeps it ≤ 1 % (p99 ≤ 1 ms) and ≤ 0.1 %.
Fluid bound for comparison: after a stall the backlog drains at (1 − ρ) per unit time, so the slots that exceed
L = 1 ms number n(S) ≈ max(0, S − (L − ρΔ)) / ((1 − ρ)·Δ) per stall, and p99 needs K ≥ 100·n(S).
A snapshot follower (v0.17) removes S from the engine path entirely; its cost is a share of a core instead.
"""
import json, math, sys
import numpy as np
A = sys.argv[1] if len(sys.argv) > 1 else "."
rng = np.random.default_rng(17)
rb = json.load(open(f"{A}/recovery_bench.json"))["runs"]["self"]
e_ms_per_mb = float(np.median([r["encode_ms_p50"] / (r["snapshot_bytes"] / 1e6) for r in rb]))
DELTA, L, CV = 0.25, 1.0, 0.3
sig = math.sqrt(math.log(1 + CV ** 2))

def run(M, rho, K, slots=400_000):
    S = e_ms_per_mb * M
    mu = math.log(rho * DELTA) - sig ** 2 / 2
    s = rng.lognormal(mu, sig, slots)
    s[K - 1::K] += S
    W, bad = 0.0, 0
    for x in s:
        if W + x > L:
            bad += 1
        W = max(0.0, W + x - DELTA)
    return bad / slots

def fluid_n(M, rho):
    S = e_ms_per_mb * M
    return max(0.0, S - (L - rho * DELTA)) / ((1 - rho) * DELTA)

out = {"note": __doc__.strip(), "encode_ms_per_mb": e_ms_per_mb, "rows": []}
for M in (1.0, 8.74, 100.0):
    for rho in (0.5, 0.8):
        row = {"snapshot_mb": M, "rho": rho, "stall_ms": round(e_ms_per_mb * M, 2),
               "fluid_bad_slots_per_stall": round(fluid_n(M, rho), 1),
               "fluid_K_p99": math.ceil(100 * fluid_n(M, rho)), "base_bad_frac": run(M, rho, 10 ** 9)}
        for target, key in ((0.01, "K_p99"), (0.001, "K_p999")):
            K = 64
            while K <= 2 ** 22 and run(M, rho, K, slots=max(400_000, 8 * K)) > target:
                K *= 2
            row[key] = K
            row[key + "_s"] = K * DELTA / 1000
        out["rows"].append(row)
        print(row)
json.dump(out, open(f"{A}/snapshot_stall_mc.json", "w"), indent=1)
