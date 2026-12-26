"""
Property-based fuzz test of Theorem A / Lemma 5-7's quorum-intersection
argument: not a proof (the closed-form proof in Section 4.1 already exists
and is what's trusted), but a computational sanity check that hunts for a
counterexample under randomized adversarial coalitions and quorum formation.
Finding zero counterexamples across many trials is expected (the theorem is
proved); the value is in confirming the *model implemented here* matches the
model the proof is about, catching an off-by-one or boundary-condition bug
that a hand proof reading would not.
"""
import random

random.seed(2718)

def random_trial(n, rng):
    """n validators, each with random positive stake; a random Byzantine set
    with stake fraction < 1/3; two independently drawn 'quorums' Q, Q' each
    with stake fraction >= 2/3 of TOTAL stake, drawn to try to avoid overlapping
    on honest validators (adversarial construction attempt)."""
    stakes = [rng.random() + 0.01 for _ in range(n)]
    total = sum(stakes)
    order = list(range(n))
    rng.shuffle(order)
    b_stake = 0.0
    byzantine = set()
    for i in order:
        if (b_stake + stakes[i]) / total < 1/3:
            byzantine.add(i)
            b_stake += stakes[i]
    honest = [i for i in range(n) if i not in byzantine]

    def draw_quorum(threshold_frac, avoid=None):
        """Adversarially try to build a threshold-crossing quorum that avoids
        the 'avoid' set of honest validators as much as possible, filling
        with Byzantine + remaining honest only if forced."""
        avoid = avoid or set()
        cand = sorted(byzantine, key=lambda i: -stakes[i]) + \
               sorted([i for i in honest if i not in avoid], key=lambda i: -stakes[i]) + \
               sorted([i for i in honest if i in avoid], key=lambda i: -stakes[i])
        chosen, s = [], 0.0
        for i in cand:
            if s / total >= threshold_frac:
                break
            chosen.append(i)
            s += stakes[i]
        return set(chosen), s / total

    return stakes, total, byzantine, honest, draw_quorum

def check_lemma(n, threshold_a, threshold_b, min_intersection, rng, trials):
    """Verify: s(Q)>=threshold_a and s(Q')>=threshold_b => s(Q∩Q') > min_intersection
    (as a STAKE FRACTION), by adversarially trying to minimize the intersection."""
    violations = 0
    for _ in range(trials):
        stakes, total, byzantine, honest, draw_quorum = random_trial(n, rng)
        Q, sQ = draw_quorum(threshold_a)
        # try to make Q' avoid Q's honest members specifically
        Qp, sQp = draw_quorum(threshold_b, avoid=(Q & set(honest)))
        if sQ < threshold_a or sQp < threshold_b:
            continue  # couldn't even form the quorum at this n -- skip, not a counterexample
        inter = Q & Qp
        s_inter = sum(stakes[i] for i in inter) / total
        if s_inter <= min_intersection - 1e-9:
            violations += 1
    return violations

def check_theorem_a_honest_in_intersection(n, rng, trials):
    """Lemma 7's use in Theorem A: f<1/3 and s(Q)>=2/3 => Q contains an honest
    validator not in the Byzantine set, for EVERY such Q an adversary can form."""
    violations = 0
    for _ in range(trials):
        stakes, total, byzantine, honest, draw_quorum = random_trial(n, rng)
        Q, sQ = draw_quorum(2/3, avoid=set(honest))  # adversary: pack Q with Byzantine + minimum honest
        if sQ < 2/3:
            continue
        if not (Q & set(honest)):
            violations += 1
    return violations

rng = random.Random(2718)
TRIALS = 20000

print("=== Fuzz test: Lemma 5 (s(Q),s(Q')>=2/3 => s(Q∩Q')>=1/3) ===")
for n in (4, 7, 10, 21, 64):
    v = check_lemma(n, 2/3, 2/3, 1/3, rng, TRIALS)
    print(f"n={n:3d}  trials={TRIALS}  violations={v}")

print("\n=== Fuzz test: Lemma 6 (s(Q)>=4/5,s(Q')>=2/3 => s(Q∩Q')>=7/15) ===")
for n in (4, 7, 10, 21, 64):
    v = check_lemma(n, 4/5, 2/3, 7/15, rng, TRIALS)
    print(f"n={n:3d}  trials={TRIALS}  violations={v}")

print("\n=== Fuzz test: Lemma 7 / Theorem A's use of it (f<1/3, s(Q)>=2/3 => Q meets honest set) ===")
for n in (4, 7, 10, 21, 64):
    v = check_theorem_a_honest_in_intersection(n, rng, TRIALS)
    print(f"n={n:3d}  trials={TRIALS}  violations={v}")

print("\nExpected result: 0 violations everywhere -- the lemmas are proved, this")
print("is a model-implementation sanity check, not independent evidence of truth.")
print("A nonzero count would mean this simulation's quorum-formation model")
print("diverges from what the closed-form proof assumes -- worth investigating,")
print("not evidence the theorem itself is wrong.")
