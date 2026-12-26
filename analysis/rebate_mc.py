"""Monte Carlo and exact checks of the maker rebate (nimbus-match, v0.14), in exact integer arithmetic.

Rule: with maker fee 0, taker rate t and rebate rate ρ ≤ t (basis points), a fill of notional n charges the taker
⌈n·t/10⁴⌉, pays the maker ⌊n·ρ/10⁴⌋ and credits the collector the difference. Reported:
 1. formula: the engine's overflow-free form (n div 10⁴)·ρ + ((n mod 10⁴)·ρ) div 10⁴ equals ⌊n·ρ/10⁴⌋ (random n < 2¹²⁸);
 2. collector take ⌈n·t/10⁴⌉ − ⌊n·ρ/10⁴⌋ ≥ 0 for every ρ ≤ t: exhaustive on a grid, random at large n; its excess over
    the exact spread n·(t − ρ)/10⁴ lies in [0, 2) and its mean is reported;
 3. splitting: Σ⌊n_i·ρ/10⁴⌋ ≤ ⌊Σn_i·ρ/10⁴⌋ (floor is subadditive), so a maker never earns more rebate by being filled
    in pieces; the mean amount forfeited by splitting is reported;
 4. conservation: random fill sequences between a taker, a maker and the collector, both sides, leave total quote
    unchanged and the collector never negative.
"""
import json, random, sys
random.seed(14)
A = sys.argv[1] if len(sys.argv) > 1 else "."
cf = lambda n, b: (n * b + 9_999) // 10_000
ff = lambda n, b: (n * b) // 10_000
eng = lambda n, b: (n // 10_000) * b + ((n % 10_000) * b) // 10_000
out = {"note": __doc__.strip()}

N = 1_000_000; bad = 0
for _ in range(N):
    n = random.getrandbits(random.randint(1, 127)); b = random.randint(0, 1000)
    if eng(n, b) != ff(n, b): bad += 1
out["formula"] = {"checked": N, "mismatches": bad}

checked = neg = 0; ex = []; mx = 0.0
for t in range(0, 61):
    for rho in range(0, t + 1):
        for n in range(0, 20_001, 7):
            checked += 1; take = cf(n, t) - ff(n, rho)
            if take < 0: neg += 1
            e = take - n * (t - rho) / 10_000; mx = max(mx, e)
            if not (-1e-9 <= e < 2): neg += 1
            ex.append(e)
for _ in range(500_000):
    t = random.randint(0, 1000); rho = random.randint(0, t); n = random.getrandbits(127)
    checked += 1
    if cf(n, t) - ff(n, rho) < 0: neg += 1
out["collector_take"] = {"checked": checked, "violations": neg, "mean_excess_units": round(sum(ex) / len(ex), 4),
                         "max_excess_units": round(mx, 4)}

sp = []; viol = 0
for rho in (1, 2, 5, 10, 25):
    lost = 0; M = 100_000
    for _ in range(M):
        k = random.randint(2, 20); parts = [random.randint(1, 10**6) for _ in range(k)]
        whole = ff(sum(parts), rho); pieces = sum(ff(x, rho) for x in parts)
        if pieces > whole: viol += 1
        lost += whole - pieces
    sp.append({"rebate_bps": rho, "splits": M, "mean_forfeited_units": round(lost / M, 3)})
out["splitting"] = {"violations": viol, "by_rate": sp}

seqs = fills = bad = 0
for _ in range(20_000):
    t = random.randint(0, 50); rho = random.randint(0, t)
    taker = maker = 10**30; coll = 0; total = taker + maker
    for _ in range(random.randint(1, 30)):
        n = random.randint(1, 10**9); tf, rb = cf(n, t), ff(n, rho); fills += 1
        if random.getrandbits(1):  # bid taker pays n + fee; ask maker receives n + rebate
            taker -= n + tf; maker += n + rb
        else:                      # ask taker receives n − fee; bid maker pays n, receives the rebate
            taker += n - tf; maker -= n - rb
        coll += tf - rb
        if coll < 0 or taker + maker + coll != total: bad += 1
    seqs += 1
out["conservation"] = {"sequences": seqs, "fills": fills, "violations": bad}
for k in ("formula", "collector_take", "splitting", "conservation"): print(k, out[k])
json.dump(out, open(f"{A}/rebate_mc.json", "w"), indent=1)
