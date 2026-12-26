"""
Corollary 25B invoked the Folk Theorem qualitatively: for 'sufficiently
patient' validators, collusion becomes sustainable. This makes it precise:
derive the grim-trigger critical discount factor, then verify it against a
direct Monte Carlo simulation of the repeated game (not just the algebra).

Setup, in the paper's notation:
  - Honest per-slot expected payoff: v_coop = R * p  (Proposition 24's proof)
  - Deviation payoff at t=0: G, REPLACING that slot's cooperative payoff
    (e.g. MEV extraction or censorship payoff -- unspecified by this draft's
    tokenomics, so parametrized as a multiple of R)
  - Post-detection punishment: permanent exclusion, v_punish = 0 (grim
    trigger). A finite jail J that ends makes deviation MORE attractive than
    this, so permanent exclusion is the most punishing -- i.e. collusion-
    RESISTANT -- case; real protocols with finite J sit at or below it.

Textbook grim-trigger condition (temptation T, reward Rw, punishment P):
    cooperate iff  Rw/(1-d) >= T + d*P/(1-d)  <=>  d >= (T - Rw)/(T - P)
With T=G, Rw=R*p, P=0:
    d* = 1 - R*p/G     (for G > R*p; if G <= R*p, cooperation always wins)
Deviation is profitable iff d < d*.

An earlier draft of this script used d* = G/(G + R*p), which matches the
correct formula only asymptotically as G grows; the simulation below caught
the discrepancy at small G. This version uses the corrected derivation.
"""
import random, math

def critical_delta(G, R, p):
    v_coop = R * p
    if G <= v_coop:
        return 0.0
    return 1.0 - v_coop / G

def mc_advantage(delta, G, R, p, horizon, trials, rng):
    """Monte Carlo estimate of E[PV(cooperate forever)] - PV(defect once at t=0, then 0).
    The honest vote lands in a finalizing quorum with probability p each slot (Bernoulli),
    so cooperation's realized payoff is stochastic; its expectation is R*p/(1-delta)."""
    diffs = []
    for _ in range(trials):
        pv_coop = 0.0
        disc = 1.0
        for _ in range(horizon):
            if rng.random() < p:
                pv_coop += R * disc
            disc *= delta
            if disc < 1e-12:
                break
        diffs.append(pv_coop - G)
    mean = sum(diffs) / len(diffs)
    var = sum((d - mean) ** 2 for d in diffs) / (len(diffs) - 1)
    se = math.sqrt(var / len(diffs))
    return mean, se

rng = random.Random(3141)
R, p = 1.0, 0.9
HORIZON, TRIALS, EPS = 5000, 6000, 0.03

def closed_form_adv(delta, G, R, p):
    return R * p / (1 - delta) - G

print(f"{'G':>5} {'d*':>7} | {'d below':>7} {'MC E[adv]':>16} {'exact':>8} | {'d above':>7} {'MC E[adv]':>16} {'exact':>8} | flips")
for k in (2, 5, 10, 50):
    G = k * R
    d_star = critical_delta(G, R, p)
    lo = d_star - EPS
    hi = min(d_star + EPS, d_star + (1 - d_star) / 2)  # stay strictly below 1
    m_lo, se_lo = mc_advantage(lo, G, R, p, HORIZON, TRIALS, rng)
    m_hi, se_hi = mc_advantage(hi, G, R, p, HORIZON, TRIALS, rng)
    flips = (m_lo < 0) and (m_hi > 0)
    print(f"{k:>4}R {d_star:>7.4f} | {lo:>7.4f} {m_lo:>+8.3f}±{se_lo:<6.3f} {closed_form_adv(lo,G,R,p):>+8.3f} | "
          f"{hi:>7.4f} {m_hi:>+8.3f}±{se_hi:<6.3f} {closed_form_adv(hi,G,R,p):>+8.3f} | {flips}")

print()
print("Also: G = 1R <= R*p = 0.9R? No (1.0 > 0.9) -> d* = 1 - 0.9 = 0.10 -- a deviation worth")
print("barely more than one honest slot is only worth taking for extremely impatient validators.")
m, se = mc_advantage(0.07, 1.0, R, p, HORIZON, TRIALS, rng)
m2, se2 = mc_advantage(0.13, 1.0, R, p, HORIZON, TRIALS, rng)
print(f"G=1R: E[adv] at d=0.07: {m:+.3f} ± {se:.3f};  at d=0.13: {m2:+.3f} ± {se2:.3f}")
