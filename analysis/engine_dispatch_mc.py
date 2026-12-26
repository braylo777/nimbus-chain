"""Monte Carlo: engine_mc.py's pipelined latency-mode frontier with a per-slot dispatch overhead added to verification.

engine_mc.py assumes the k verification chunks start the moment a slot closes. Executed on this VM (sig-bench,
engine_sig_latency.json), 8 signatures on 4 cores cost p50 155-173 us on a spin pool and 434-489 us on rayon, against
99 us predicted (one 2-signature batch per core): a dispatch overhead of about 65 us (spin pool) and 360 us (rayon,
sleeping workers). This script repeats the frontier (p99 <= 1 ms, Delta_slot = 0.25 ms, latency batching, pipelined)
with that overhead, assumed constant in k (labelled; it was measured at k = 4 only).
"""
import json, sys
A = sys.argv[1] if len(sys.argv) > 1 else "."
src = open(f"{A}/engine_mc.py").read().split("out = {")[0]
src = src.replace('A = sys.argv[1] if len(sys.argv) > 1 else "."', f'A = "{A}"')
src = src.replace("v = max(batch_cost(c) for _ in range(chunks))", "v = DISPATCH + max(batch_cost(c) for _ in range(chunks))")
g = {"DISPATCH": 0.0}
exec(src, g)
lat = json.load(open(f"{A}/engine_sig_latency.json"))
spin = [r["p50_us"] for r in lat if r["method"] == "spin pool"]
ray = [r["p50_us"] for r in lat if r["method"] == "rayon, min_batch 1"]
pred = next(r["p50_us"] for r in json.load(open(f"{A}/engine_sig_sweep_1t.json")) if r["n"] == 2)
d_spin = round(sum(spin) / len(spin) - pred, 1)
d_ray = round(sum(ray) / len(ray) - pred, 1)
out = {"note": __doc__.strip(), "predicted_8_sig_us": pred, "dispatch_spin_us": d_spin, "dispatch_rayon_us": d_ray, "frontier": []}
for label, d in (("ideal (engine_mc)", 0.0), ("spin pool, measured dispatch", d_spin), ("rayon, measured dispatch", d_ray)):
    g["DISPATCH"] = d
    for flush in (50.0, 20.0):
        for k in (4, 16, 64):
            lo, hi = 0.0, 2048.0
            g["random"].seed(7)
            for _ in range(11):
                mid = (lo + hi) / 2
                p50, p99, st = g["run"](mid, k, flush, slots=8000, D=250.0, m=1, piped=True)
                lo, hi = (mid, hi) if (st and p99 <= 1.0) else (lo, mid)
            row = {"dispatch": label, "dispatch_us": d, "flush_us": flush, "k": k, "max_lambda_per_ms": round(lo, 1)}
            out["frontier"].append(row); print(row, flush=True)
json.dump(out, open(f"{A}/engine_dispatch_mc.json", "w"), indent=1)
