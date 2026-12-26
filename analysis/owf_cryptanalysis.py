"""
Empirical cryptanalysis of the Appendix A candidate OWF:
    s_i = s_{i-1}*(1 + x_i) + x_i*p_i  mod q

Goal: check the specific properties Appendix A's gap panel lists as required
before any one-wayness claim (avalanche; algebraic structure). This is NOT a
hardness proof -- it is empirical testing of a concrete construction, exactly
the "required before any claim" program the whitepaper already calls for (O7).
"""
import random
import time

random.seed(1729)

def is_prime(k, rounds=20):
    if k < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if k % p == 0: return k == p
    d, r = k - 1, 0
    while d % 2 == 0:
        d //= 2; r += 1
    for _ in range(rounds):
        a = random.randrange(2, k - 1)
        x = pow(a, d, k)
        if x in (1, k - 1): continue
        for _ in range(r - 1):
            x = pow(x, 2, k)
            if x == k - 1: break
        else:
            return False
    return True

def next_prime(n):
    n += 1
    if n % 2 == 0: n += 1
    while not is_prime(n): n += 2
    return n

Q = next_prime(2**61)  # 61-bit test modulus (production would use a much larger q; this is for empirical testing only)

def step(s, x, p, q=Q):
    return (s * (1 + x) + x * p) % q

def inv_step(s_i, x, p, q=Q):
    """Given s_i, x_i, p_i -- recover s_{i-1}, IF (1+x_i) is invertible mod q."""
    denom = (1 + x) % q
    inv = pow(denom, -1, q)
    return ((s_i - x * p) * inv) % q

# ---------------------------------------------------------------------------
# TEST 1: single-step algebraic invertibility (exact, not probabilistic)
# ---------------------------------------------------------------------------
print("=== TEST 1: single-step invertibility ===")
trials = 200_000
recovered_ok = 0
non_invertible = 0
for _ in range(trials):
    s_prev = random.randrange(Q)
    x = random.randrange(Q)
    p = random.randrange(Q)
    if (1 + x) % Q == 0:
        non_invertible += 1
        continue
    s_i = step(s_prev, x, p)
    recovered = inv_step(s_i, x, p)
    if recovered == s_prev:
        recovered_ok += 1
print(f"trials={trials}  exact single-step inversions={recovered_ok}  "
      f"non-invertible (x=q-1) cases={non_invertible}  "
      f"success rate given invertible={recovered_ok/(trials-non_invertible):.6f}")

# ---------------------------------------------------------------------------
# TEST 2: meet-in-the-middle feasibility on a short chain (m small, q small)
# demonstrates the O(q^(m/2)) vs O(q^m) gap directly, at a toy scale.
# ---------------------------------------------------------------------------
print("\n=== TEST 2: meet-in-the-middle on toy-scale chain ===")
Q_TOY = next_prime(40)  # tiny modulus so both brute force and MITM finish in this run
M = 6  # chain length

def run_forward(s0, xs, ps, q):
    s = s0
    for x, p in zip(xs, ps):
        s = step(s, x, p, q)
    return s

s0 = random.randrange(Q_TOY)
ps = [random.randrange(Q_TOY) for _ in range(M)]
secret_xs = [random.randrange(Q_TOY) for _ in range(M)]
target = run_forward(s0, secret_xs, ps, Q_TOY)

t0 = time.time()
half = M // 2
# forward table: s0 -> s_{half} over all x-guesses for the first half
forward = {}
def build_forward(depth, s, prefix):
    if depth == half:
        forward[s] = prefix
        return
    for x in range(Q_TOY):
        build_forward(depth + 1, step(s, x, ps[depth], Q_TOY), prefix + (x,))
build_forward(0, s0, ())

# backward table: target -> s_{half} over all x-guesses for the second half, using inv_step
backward = {}
def build_backward(depth, s, suffix):
    if depth == M - half:
        backward[s] = suffix
        return
    idx = M - 1 - depth
    for x in range(Q_TOY):
        if (1 + x) % Q_TOY == 0:
            continue
        build_backward(depth + 1, inv_step(s, x, ps[idx], Q_TOY), (x,) + suffix)
build_backward(0, target, ())

match = None
for mid_state, pre in forward.items():
    if mid_state in backward:
        match = pre + backward[mid_state]
        break
t1 = time.time()

brute_force_space = Q_TOY ** M
mitm_space = 2 * (Q_TOY ** half)
valid_preimage = (match is not None) and (run_forward(s0, match, ps, Q_TOY) == target)
print(f"Q_TOY={Q_TOY}  chain length m={M}  (state space ≪ input space at this toy scale, "
      f"so many x-sequences collide onto one target -- exact-secret recovery isn't expected)")
print(f"MITM found A valid preimage of the target: {valid_preimage}")
print(f"recovered sequence is the exact original secret: {match == tuple(secret_xs)}")
print(f"wall time: {t1-t0:.3f}s")
print(f"brute-force search space:  Q^m       = {brute_force_space:,}")
print(f"meet-in-the-middle space:  2*Q^(m/2) = {mitm_space:,}")
print(f"space reduction factor: {brute_force_space/mitm_space:,.1f}x")
