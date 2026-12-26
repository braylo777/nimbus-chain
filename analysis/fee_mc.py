"""Monte Carlo and exact checks of the engine's fee rule (nimbus-match, v0.12), in exact integer arithmetic.

Rule: a fill of notional n charges ⌈n·b/10⁴⌉ (b the rate in basis points); a bid for r lots at p locks
L(p, r) = p·r + ⌈p·r·B/10⁴⌉ + r, B the larger rate. Reported:
 1. rounding: overcharge e = ⌈x⌉ − x, x = n·b/10⁴, per fill — mean and maximum, absolute (quote units) and relative to
    the exact fee, by notional size;
 2. splitting: Σ⌈n_i·b/10⁴⌉ ≥ ⌈Σ n_i·b/10⁴⌉ for every split (ceiling is superadditive), checked on random splits — no
    order can lower its fee by trading in pieces; with floor rounding the same splits would (counted);
 3. lock coverage: for every r, q ≤ r and fill price p' ≤ p, L(p, r) − L(p, r − q) ≥ p'·q + ⌈p'·q·b/10⁴⌉ (b ≤ B),
    checked exhaustively on a grid and randomly at large magnitudes;
 4. capital overhead of the fee reserve: L(p, r)/(p·r) − 1, by price.
"""
import json, random, sys
random.seed(12)
A = sys.argv[1] if len(sys.argv) > 1 else "."
cf = lambda n, b: (n * b + 9_999) // 10_000          # ⌈n·b/10⁴⌉ (Python integers: exact)
ff = lambda n, b: (n * b) // 10_000
def L(p, r, B): return p * r if B == 0 or r == 0 else p * r + cf(p * r, B) + r
out = {"note": __doc__.strip()}

# 1. rounding by notional decade
rows = []
for b in (2, 5, 10, 25):
    for lo in (10**2, 10**3, 10**4, 10**5, 10**6, 10**8):
        s_abs = s_rel = 0.0; mx_rel = 0.0; N = 200_000
        for _ in range(N):
            n = random.randint(lo, 10 * lo - 1)
            x = n * b / 10_000; e = cf(n, b) - x
            s_abs += e; rel = e / x; s_rel += rel; mx_rel = max(mx_rel, rel)
        rows.append({"bps": b, "notional_from": lo, "mean_overcharge_units": round(s_abs / N, 4),
                     "mean_relative": s_rel / N, "max_relative": mx_rel})
out["rounding"] = rows

# 2. splitting
viol_ceil = viol_floor = trials = 0
for _ in range(200_000):
    b = random.choice([2, 5, 10, 25]); k = random.randint(2, 20)
    parts = [random.randint(1, 10**6) for _ in range(k)]
    total = sum(parts); trials += 1
    if sum(cf(x, b) for x in parts) < cf(total, b): viol_ceil += 1
    if sum(ff(x, b) for x in parts) < ff(total, b): viol_floor += 1
out["splitting"] = {"trials": trials, "ceil_cheaper_by_splitting": viol_ceil, "floor_cheaper_by_splitting": viol_floor}

# 3. lock coverage
bad = checked = 0
for B in (1, 2, 5, 25, 1000):
    for b in sorted({0, 1, B // 2, B}):
        for p in range(1, 40):
            for r in range(1, 25):
                for q in range(1, r + 1):
                    for pf in (1, p // 2 or 1, p):
                        checked += 1
                        if L(p, r, B) - L(p, r - q, B) < pf * q + cf(pf * q, b): bad += 1
for _ in range(300_000):
    B = random.choice([1, 5, 25, 1000]); b = random.randint(0, B)
    p = random.randint(1, 2**64 - 1); r = random.randint(1, 2**64 - 1); q = random.randint(1, r); pf = random.randint(1, p)
    checked += 1
    if L(p, r, B) - L(p, r - q, B) < pf * q + cf(pf * q, b): bad += 1
out["lock_coverage"] = {"checked": checked, "violations": bad}

# 4. reserve overhead
ov = []
for B in (5, 25):
    for p in (10, 100, 1_000, 10_000, 100_000):
        r = 1_000
        ov.append({"B_bps": B, "price_ticks": p, "overhead": L(p, r, B) / (p * r) - 1})
out["reserve_overhead"] = ov
for k in ("splitting", "lock_coverage"): print(k, out[k])
for r in rows: print(r)
for r in ov: print(r)
json.dump(out, open(f"{A}/fee_mc.json", "w"), indent=1)
