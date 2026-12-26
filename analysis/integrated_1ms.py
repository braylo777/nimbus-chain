"""
Section 6.4 established: network-only threshold for p99 <= 1 ms is ~0.19 ms one-way
(38 km), but production BLS aggregate-verify alone costs ~1.45 ms, so the target is
unreachable with a BLS aggregate on the critical path.

This script (1) measures Ed25519 verification (libsodium via PyNaCl), including
multi-threaded throughput, and (2) runs ONE integrated Monte Carlo in which network
arrival, dissemination, and signature verification all sit on the same critical path,
for four architectures:

  BLS-agg  : votes arrive; after the quorum-th arrival, aggregate-verify once (measured).
  Ed25519  : each vote verified ON ARRIVAL by a k-core worker pool (FIFO queue);
             the certificate is valid when the quorum-th VERIFIED vote completes.
             Verification overlaps network wait, so only the tail verify is on the
             critical path -- if the pool keeps up with arrivals.

each at two link speeds for dissemination (Appendix B: 576 KB coded shreds):
  10 GbE -> 0.46 ms;  100 GbE -> 0.046 ms.
"""
import time, math, random, statistics
from concurrent.futures import ThreadPoolExecutor
from nacl.signing import SigningKey

rng = random.Random(1618)

# ------------------------------------------------------------------ measurement
msg = b'nimbus-cert-test-message-32bytes!'
keys = [SigningKey.generate() for _ in range(64)]
sigs = [(k.verify_key, k.sign(msg).signature) for k in keys]

samples = []
for i in range(3000):
    vk, sg = sigs[i % 64]
    t0 = time.perf_counter(); vk.verify(msg, sg); t1 = time.perf_counter()
    samples.append((t1 - t0) * 1000)
samples.sort()
ed_med = statistics.median(samples)
ed_p99 = samples[int(0.99 * len(samples))]
print(f"Ed25519 single verify (PyNaCl/libsodium, 3000 samples): median {ed_med:.4f} ms, p99 {ed_p99:.4f} ms")

def verify_one(pair):
    vk, sg = pair
    vk.verify(msg, sg)

batch = sigs * 20  # 1280 verifies
for k in (1, 2, 4):
    with ThreadPoolExecutor(max_workers=k) as ex:
        t0 = time.perf_counter(); list(ex.map(verify_one, batch)); t1 = time.perf_counter()
    print(f"  {k} thread(s): {len(batch)/(t1-t0):>8,.0f} verifies/s  "
          f"({(t1-t0)/len(batch)*1000:.4f} ms per verify, amortized)")

BLS_AGG_VERIFY_MS = 1.45  # production blst figure from Section 6.4 (flat in n)
BLS_AGGREGATE_MS = 0.06   # aggregation step, same benchmark
CORES = 4

# ------------------------------------------------------------------ integrated model
def arrivals(n, one_way_median, sigma):
    mu = math.log(one_way_median)
    return sorted(rng.lognormvariate(mu, sigma) + rng.lognormvariate(mu, sigma) for _ in range(n))

def round_time(scheme, n, need, one_way_median, sigma):
    arr = arrivals(n, one_way_median, sigma)
    if scheme == "bls":
        return arr[need - 1] + BLS_AGGREGATE_MS + BLS_AGG_VERIFY_MS
    # ed25519: k-server FIFO queue, service time bootstrapped from measured samples
    free = [0.0] * CORES
    done = []
    for a in arr:
        i = min(range(CORES), key=lambda j: free[j])
        start = max(a, free[i])
        finish = start + rng.choice(samples)
        free[i] = finish
        done.append(finish)
    done.sort()
    return done[need - 1]

def slot_finality(scheme, t_dissem, n, one_way_median, sigma):
    fast = t_dissem + round_time(scheme, n, math.ceil(0.8 * n), one_way_median, sigma)
    slow = t_dissem + round_time(scheme, n, math.ceil(2 * n / 3), one_way_median, sigma) \
                    + round_time(scheme, n, math.ceil(2 * n / 3), one_way_median, sigma)
    return min(fast, slow)

def p99(scheme, t_dissem, n, one_way_median, sigma, trials):
    xs = sorted(slot_finality(scheme, t_dissem, n, one_way_median, sigma) for _ in range(trials))
    return xs[int(0.99 * trials)], statistics.mean(xs)

SIGMA, N = 0.3, 21
C_FIBER_KM_PER_MS = 200.0  # 2e8 m/s = 200 km/ms
print(f"\nIntegrated threshold search: n={N}, sigma={SIGMA}, target p99 <= 1.000 ms, {CORES}-core verify pool")
print(f"{'architecture':>22}  {'t_dissem':>8}  {'p99 floor':>10}  {'max one-way median':>19}  {'distance budget':>16}  {'p99 / mean at threshold':>24}")
for scheme, label in (("bls", "BLS aggregate"), ("ed", "Ed25519 on-arrival")):
    for t_dissem, link in ((0.46, "10 GbE"), (0.046, "100 GbE")):
        floor, _ = p99(scheme, t_dissem, N, 0.0005, SIGMA, 3000)
        if floor > 1.0:
            print(f"{label+' '+link:>22}  {t_dissem:>6.3f}ms  {floor:>8.3f}ms  {'infeasible':>19}  {'—':>16}  {'—':>24}")
            continue
        lo, hi = 0.0005, 1.0
        for _ in range(22):
            mid = (lo + hi) / 2
            v, _ = p99(scheme, t_dissem, N, mid, SIGMA, 2500)
            if v <= 1.0: lo = mid
            else: hi = mid
        v, mean = p99(scheme, t_dissem, N, lo, SIGMA, 20000)
        print(f"{label+' '+link:>22}  {t_dissem:>6.3f}ms  {floor:>8.3f}ms  {lo:>16.4f}ms  "
              f"{lo*C_FIBER_KM_PER_MS:>13.1f}km  {v:>9.3f} / {mean:.3f} ms")
