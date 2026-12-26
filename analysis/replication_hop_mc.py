"""Monte Carlo: windowed replication reach with a per-hop processing cost, and acknowledgement-timeout sizing.

replication_mc.py models an acknowledgement as RTT + transfer + flush. Executed over loopback TCP (tcp_bench.json),
two replicas add ≈1 ms at p50 with HMAC links and ≈1.2 ms with Ed25519 links on a shared 4-vCPU VM, against ≈0.1 ms
predicted: the difference is per-hop processing — authentication (Ed25519: sign 28 + verify 60 us at each end,
≈176 us per hop; HMAC-SHA384: a few us) and thread wake-ups of the sending, serving and acknowledging threads. This
script adds a per-hop processing term c_hop to every acknowledgement and recomputes the windowed reach (largest
replica distance with p99 <= 1 ms; k = 16; replicas (r, a) = (2, 2) and (4, 3)) for
  c_hop = 0 (replication_mc.py), 30 us (HMAC, spinning I/O threads: assumed), 176 us (Ed25519 on dedicated cores:
  measured operation costs), ~1000 us (this VM, sleeping I/O threads, measured), and the polled I/O path of v0.11
  measured on this VM (tcp_polled_bench.json, config B: median added p50 over 3 runs).
Timeout sizing: with RTT ~ LogNormal(ln m, sigma^2), a healthy replica is dropped spuriously when an acknowledgement
exceeds tau; tau = (m + c_hop) exp(sigma z) makes that probability 1 - Phi(z) per batch. The Monte Carlo checks the
closed form at 1e-3 and 1e-4 and the script reports tau for 1e-9 per batch (≈ one spurious drop in 30 years of
0.25 ms slots per replica is 1e-12; both are given).
"""
import json, math, random, sys
A = sys.argv[1] if len(sys.argv) > 1 else "."
src = open(f"{A}/replication_mc.py").read().split('if __name__ == "__main__":')[0]
src = src.replace('A = sys.argv[1] if len(sys.argv) > 1 else "."', f'A = "{A}"')
src = src.replace("acks = sorted(med * math.exp(random.gauss(0, SIGMA)) + xfer + F for _ in range(r))",
                  "acks = sorted(med * math.exp(random.gauss(0, SIGMA)) + xfer + F + CHOP for _ in range(r))")
g = {"CHOP": 0.0}
exec(src, g)
tcp = json.load(open(f"{A}/tcp_bench.json"))
def med(xs): xs = sorted(xs); return xs[len(xs) // 2]
base = med([r["p50_ms"] for run in tcp["runs"]["1000"] for r in run["rows"] if r["auth"] == "none"])
added = {a: round((med([r["p50_ms"] for run in tcp["runs"]["1000"] for r in run["rows"] if r["auth"] == a]) - base) * 1000)
         for a in ("signatures", "mac")}
pb = json.load(open(f"{A}/tcp_polled_bench.json"))
polled_added = round((med([r["p50_ms"] for run in pb["B"] for r in run["rows"] if r["auth"] == "mac-polled"])
                      - med([r["p50_ms"] for run in pb["B"] for r in run["rows"] if r["auth"] == "none"])) * 1000)
out = {"note": __doc__.strip(), "measured_added_p50_us_1ms_slots": added, "measured_added_p50_us_polled": polled_added,
       "reach": [], "timeout": []}
for label, c in (("none (replication_mc)", 0.0), ("HMAC, spinning I/O (assumed)", 30.0),
                 ("Ed25519, dedicated cores", 176.0), ("this VM, HMAC (measured)", float(added["mac"])),
                 ("this VM, HMAC, polled I/O (measured)", float(polled_added))):
    g["CHOP"] = c
    for r, a in ((2, 2), (4, 3)):
        g["random"].seed(5)
        lo, hi = 0.0, 100.0
        for _ in range(9):
            mid = (lo + hi) / 2
            p99, st = g["run"](150.0, 16, mid, r, a, True)
            lo, hi = (mid, hi) if (st and p99 <= 1.0) else (lo, mid)
        row = {"c_hop": label, "c_hop_us": c, "replicas": r, "need": a, "max_km_at_150_per_ms": round(lo, 1)}
        out["reach"].append(row); print(row, flush=True)
# Timeout sizing
Phi = lambda z: 0.5 * math.erfc(-z / math.sqrt(2))
def z_for(p):
    lo, hi = 0.0, 10.0
    for _ in range(100):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if 1 - Phi(mid) > p else (lo, mid)
    return hi
sigma = g["SIGMA"]
random.seed(9)
for d_km in (5.0, 20.0):
    for c in (30.0, 176.0):
        m = 2 * (g["C0"] + d_km / g["V_KM_PER_US"])
        for p in (1e-3, 1e-4, 1e-9, 1e-12):
            z = z_for(p)
            tau = (m + c) * math.exp(sigma * z)
            row = {"km": d_km, "c_hop_us": c, "target": p, "z": round(z, 3), "tau_us": round(tau, 1)}
            if p >= 1e-4:
                n = 2_000_000
                hits = sum(1 for _ in range(n) if (m + c) * math.exp(random.gauss(0, sigma)) > tau)
                row["mc_rate"] = hits / n
            out["timeout"].append(row); print(row, flush=True)
json.dump(out, open(f"{A}/replication_hop_mc.json", "w"), indent=1)
