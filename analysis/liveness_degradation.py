"""
How does the certificate race degrade as live (responsive) stake drops below
1.0? Offline-honest validators (distinct from corrupted, per Section 2.2)
simply never return a vote. This directly informs Open Problem O4
("fast-path liveness, live stake <4/5") with a computed curve instead of
leaving it purely qualitative.
"""
import random, math

random.seed(4041)

T_DISSEM_MS = 0.46
SLOT_TIMEOUT_MS = 400.0

def quorum_time_partial(one_way_median_ms, sigma, n, live_frac, threshold_frac, rng):
    mu = math.log(one_way_median_ms)
    n_live = max(1, round(n * live_frac))
    rtts = []
    for _ in range(n_live):
        rtts.append(rng.lognormvariate(mu, sigma) + rng.lognormvariate(mu, sigma))
    rtts.sort()
    need = math.ceil(threshold_frac * n)  # threshold is a fraction of TOTAL stake, not live stake
    if need > n_live:
        return None  # cannot reach threshold even if every live validator responds
    return rtts[need - 1]

def simulate(n, one_way_median_ms, sigma, live_frac, trials, rng):
    fin = []
    fast_ok, slow_ok = 0, 0
    for _ in range(trials):
        t_fast = quorum_time_partial(one_way_median_ms, sigma, n, live_frac, 4/5, rng)
        t_slow_r1 = quorum_time_partial(one_way_median_ms, sigma, n, live_frac, 2/3, rng)
        t_slow_r2 = quorum_time_partial(one_way_median_ms, sigma, n, live_frac, 2/3, rng)
        t_f = T_DISSEM_MS + t_fast if (t_fast is not None and T_DISSEM_MS + t_fast <= SLOT_TIMEOUT_MS) else float('inf')
        t_s = (T_DISSEM_MS + t_slow_r1 + t_slow_r2) if (t_slow_r1 is not None and t_slow_r2 is not None) else float('inf')
        if t_f < float('inf'): fast_ok += 1
        if t_s < float('inf'): slow_ok += 1
        fin.append(min(t_f, t_s))
    finite = [x for x in fin if x < float('inf')]
    stalled = trials - len(finite)
    mean = sum(finite)/len(finite) if finite else float('inf')
    return {'live_frac': live_frac, 'fast_rate': fast_ok/trials, 'slow_rate': slow_ok/trials,
            'stall_rate': stalled/trials, 'mean_ms': mean}

rng = random.Random(4041)
print(f"{'live stake':>10}  {'fast-path rate':>15}  {'slow-path rate':>15}  {'stall rate':>11}  {'mean finality':>14}")
for live_frac in (1.00, 0.90, 0.85, 0.80, 0.75, 0.70, 0.67, 0.60, 0.50):
    r = simulate(21, 18.0, 0.5, live_frac, 8000, rng)
    mean_str = f"{r['mean_ms']:.1f} ms" if r['mean_ms'] < float('inf') else "never"
    print(f"{live_frac*100:>9.0f}%  {r['fast_rate']*100:>14.1f}%  {r['slow_rate']*100:>14.1f}%  "
          f"{r['stall_rate']*100:>10.2f}%  {mean_str:>14}")
