"""Certificate availability: n certifiers, quorum q = floor(2n/3) + 1 (the smallest q with 3q > 2n), each unavailable
independently with probability u at the moment a checkpoint is to be certified. Exact binomial probability that fewer
than q are available, checked by Monte Carlo (10^6 trials), and the largest number of crashed or refusing
certifiers tolerated (n - q)."""
import json, math, random, sys
A = sys.argv[1] if len(sys.argv) > 1 else "."
random.seed(13)
rows = []
for n in (4, 7, 10, 13, 22):
    q = 2 * n // 3 + 1
    for u in (0.01, 0.05, 0.1):
        exact = sum(math.comb(n, k) * (1 - u) ** k * u ** (n - k) for k in range(q))
        T = 1_000_000
        mc = sum(1 for _ in range(T) if sum(random.random() >= u for _ in range(n)) < q) / T
        rows.append({"n": n, "q": q, "tolerated": n - q, "u": u, "p_no_certificate": exact, "mc": mc})
        print(rows[-1], flush=True)
json.dump({"note": __doc__.strip(), "rows": rows}, open(f"{A}/certify_mc.json", "w"), indent=1)
