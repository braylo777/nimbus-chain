"""Certifier catch-up after a restart (nimbus-bridge v0.16): snapshots versus replay from genesis.

The engine runs at load ρ of its measured capacity r_e (entries/s); a certifier re-executes at its measured rate
r_c (certify_bench.json: each run's pair, same host). A certifier that stops for D seconds and restarts must
re-execute a backlog of N entries while new ones keep arriving at λ = ρ·r_e, so it is level again after
    T = t_restore + N / (r_c − λ)      if r_c > λ, and never otherwise.
With a snapshot every K slots of Δ = 0.25 ms, N = λ·(A + D) with A ~ U(0, K·Δ) the snapshot's age at the crash;
t_restore = the measured resume time scaled linearly with the snapshot size s (16.7 ms at 1.04 MB). Without
snapshots N = λ·(H + D), H the history since genesis. Downtime D: lognormal, median 5 s, p99 60 s (assumed).
Writing a snapshot costs w = the measured write time per MB × s (fsync included); it runs on the replication path,
so it delays one acknowledgement by w every K·Δ: duty w / (K·Δ).
"""
import json, math, sys
import numpy as np
A = sys.argv[1] if len(sys.argv) > 1 else "."
rng = np.random.default_rng(16)
runs = json.load(open(f"{A}/certify_bench.json"))["runs"]
pairs = [(r["engine_per_s"], r["replay_per_s"]) for r in runs]
mb = runs[0]["snapshot_bytes"] / 1e6
resume_per_mb = float(np.median([r["resume_ms"] for r in runs])) / 1e3 / mb       # s per MB
write_per_mb = float(np.median([r["snapshot_write_ms"] for r in runs])) / 1e3 / mb  # s per MB
SLOT = 0.25e-3
M = 200_000
mu, sig = math.log(5.0), (math.log(60.0) - math.log(5.0)) / 2.3263
out = {"note": __doc__.strip(), "resume_s_per_mb": resume_per_mb, "write_s_per_mb": write_per_mb,
       "replay_over_engine": [round(c / e, 3) for e, c in pairs], "rows": [], "genesis": []}

def catch_up(rho, K, size_mb, history_s=None):
    idx = rng.integers(0, len(pairs), M)  # one measured (engine, replay) pair per trial
    e = np.array([pairs[i][0] for i in idx]); c = np.array([pairs[i][1] for i in idx])
    lam = rho * e
    D = rng.lognormal(mu, sig, M)
    age = rng.random(M) * K * SLOT if history_s is None else history_s
    N = lam * (age + D)
    margin = c - lam
    T = np.where(margin > 0, size_mb * resume_per_mb + N / np.maximum(margin, 1e-9), np.inf)
    return T

def q(T, p):
    v = float(np.quantile(T, p))
    return None if math.isinf(v) else round(v, 2)

for size_mb in (1.04, 100.0):
    for K in (4_096, 65_536, 1_048_576):
        for rho in (0.5, 0.8, 0.9):
            T = catch_up(rho, K, size_mb)
            w = size_mb * write_per_mb
            out["rows"].append({"state_mb": size_mb, "K_slots": K, "interval_s": K * SLOT, "rho": rho,
                                "p50_s": q(T, 0.5), "p99_s": q(T, 0.99), "never_frac": float(np.mean(np.isinf(T))),
                                "write_s": round(w, 4), "duty": w / (K * SLOT)})
for H in (3600.0, 86400.0):
    for rho in (0.5, 0.8, 0.9):
        T = catch_up(rho, 1, 1.04, history_s=H)
        out["genesis"].append({"history_s": H, "rho": rho, "p50_s": q(T, 0.5), "p99_s": q(T, 0.99),
                               "never_frac": float(np.mean(np.isinf(T)))})
for r in out["rows"]: print(r)
for r in out["genesis"]: print(r)
print("ratios", out["replay_over_engine"], "resume s/MB", resume_per_mb, "write s/MB", write_per_mb)
json.dump(out, open(f"{A}/snapshot_mc.json", "w"), indent=1)
