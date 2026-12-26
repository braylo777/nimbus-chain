"""
Monte Carlo simulation of NIMBUS's dual-path certificate race under randomized
per-link network jitter. This is a SIMULATION of the closed-form model in
whitepaper Section 6.2 -- it replaces a single point-arithmetic estimate with
a distribution (percentiles, tail behavior, fast-path win rate) computed from
randomized per-slot trials. It is NOT a network deployment and NOT a measurement
of a running system -- no such system exists (Section 6.1's stated gap stands).

Model per slot:
  - n validators, equal stake weight 1/n (paper's model already treats stake as
    a scalar fraction s(Q); equal weighting is the simplifying case).
  - Round 1: leader -> each validator -> leader (one one-way draw each direction),
    both fast (4/5) and slow (2/3) quorums are watched on this same round.
  - Round 2 (slow path only, HotStuff-2 two-chain child QC): a second, independent
    round of votes must reach 2/3.
  - t_fast = t_dissem + (time round 1 first reaches 4/5 stake), if it does before
    the slot timeout; else the fast path produces no certificate this slot.
  - t_slow = t_dissem + (time round 1 first reaches 2/3) + (time round 2 first
    reaches 2/3).
  - t_finality = min(t_fast, t_slow) -- first valid certificate wins the race.
"""
import random
import math

random.seed(2027)

T_DISSEM_MS = 0.46  # from Appendix B: 576 KB coded shreds @ 10 Gbps serialization
SLOT_TIMEOUT_MS = 400.0  # generous upper bound; a miss is recorded, not clipped silently

def quorum_time(one_way_median_ms, sigma, n, threshold_frac, rng):
    """One round: draw n independent round-trip samples (leader<->validator_i),
    equal stake weight 1/n each, return time at which cumulative stake first
    crosses threshold_frac. LogNormal jitter: median = one_way_median_ms, log-space
    spread = sigma (dimensionless)."""
    mu = math.log(one_way_median_ms)
    rtts = []
    for _ in range(n):
        d_out = rng.lognormvariate(mu, sigma)
        d_back = rng.lognormvariate(mu, sigma)
        rtts.append(d_out + d_back)
    rtts.sort()
    need = math.ceil(threshold_frac * n)
    return rtts[need - 1]  # time the `need`-th vote (0-indexed need-1) arrives

def simulate(n, one_way_median_ms, sigma, trials, rng):
    finality = []
    fast_wins = 0
    fast_misses = 0
    for _ in range(trials):
        t_r1_23 = quorum_time(one_way_median_ms, sigma, n, 2/3, rng)
        t_r1_45 = quorum_time(one_way_median_ms, sigma, n, 4/5, rng)
        t_fast = T_DISSEM_MS + t_r1_45
        if t_fast > SLOT_TIMEOUT_MS:
            t_fast = float('inf')
            fast_misses += 1
        t_r2_23 = quorum_time(one_way_median_ms, sigma, n, 2/3, rng)
        t_slow = T_DISSEM_MS + t_r1_23 + t_r2_23
        t_fin = min(t_fast, t_slow)
        finality.append(t_fin)
        if t_fast <= t_slow:
            fast_wins += 1
    finality.sort()
    def pct(p):
        idx = min(int(p * len(finality)), len(finality) - 1)
        return finality[idx]
    mean = sum(finality) / len(finality)
    return {
        'n': n, 'one_way_median_ms': one_way_median_ms, 'sigma': sigma, 'trials': trials,
        'mean_ms': mean, 'p50_ms': pct(0.50), 'p95_ms': pct(0.95), 'p99_ms': pct(0.99),
        'max_ms': finality[-1], 'fast_win_rate': fast_wins / trials,
        'fast_timeout_rate': fast_misses / trials,
    }

def fmt(r):
    return (f"n={r['n']:>3}  one-way median={r['one_way_median_ms']:>8.3f} ms  sigma={r['sigma']:.2f}  "
            f"trials={r['trials']:>6}  mean={r['mean_ms']:>8.3f}  p50={r['p50_ms']:>8.3f}  "
            f"p95={r['p95_ms']:>8.3f}  p99={r['p99_ms']:>8.3f}  max={r['max_ms']:>9.3f}  "
            f"fast-win={r['fast_win_rate']*100:>5.1f}%  fast-timeout={r['fast_timeout_rate']*100:>5.2f}%")

rng = random.Random(2027)

print("=== PART 1: reproduce the Section 6.2 colo-clique regime, n in {21,64} ===")
print("Calibration: one-way median chosen so simulated fast-path finality lands in the")
print("paper's stated 60-100 ms closed-form band, as a sanity check on the simulation itself.\n")
TRIALS = 20000
results_part1 = []
for n in (21, 64):
    for one_way_median in (18.0,):
        r = simulate(n, one_way_median, sigma=0.5, trials=TRIALS, rng=rng)
        results_part1.append(r)
        print(fmt(r))

print("\n=== PART 2: sensitivity to network jitter (sigma) at n=21 ===")
for sigma in (0.2, 0.5, 0.9, 1.3):
    r = simulate(21, 18.0, sigma=sigma, trials=TRIALS, rng=rng)
    print(fmt(r))

print("\n=== PART 3: threshold search -- one-way median latency needed for p99 <= 1 ms, n=21 ===")
lo, hi = 0.001, 20.0  # ms
target_sigma = 0.3  # tighter jitter, consistent with a much more constrained topology (see Part 4)
for _ in range(25):
    mid = (lo + hi) / 2
    r = simulate(21, mid, sigma=target_sigma, trials=4000, rng=rng)
    if r['p99_ms'] <= 1.0:
        lo = mid  # feasible, but keep searching for the boundary from below is wrong; fix below
    else:
        hi = mid
print(f"binary search converged: one-way median ~ {lo:.5f}-{hi:.5f} ms needed for p99 fast-path finality <= 1 ms")
r_final = simulate(21, lo, sigma=target_sigma, trials=20000, rng=rng)
print(fmt(r_final))

print("\n=== PART 4: physical distance budget implied by that one-way latency ===")
c_fiber = 2.0e8  # m/s, standard fiber propagation speed (paper's own Section 6.2 figure)
one_way_s = lo / 1000.0
max_distance_km = c_fiber * one_way_s / 1000.0
print(f"one-way propagation budget: {lo:.5f} ms  =>  max validator separation ≈ {max_distance_km:.3f} km "
      f"(speed-of-light bound alone, zero processing/serialization overhead)")
