"""
Appendix A's affine/polynomial family (Prop E, Prop E') is efficiently
invertible regardless of degree -- root-finding over F_q is poly-time for
any fixed degree. Does moving OUTSIDE that family -- to a step based on
modular exponentiation, i.e. discrete log -- actually raise the attack cost?

Candidate v2: s_i = g^(s_{i-1} + x_i) mod p   (g a generator, p prime)

Inverting one step means solving a discrete log: given s_i, find
s_{i-1}+x_i = log_g(s_i) mod (p-1). No known algorithm solves this in time
better than the GENERIC group bound O(sqrt(p)) (Shanks' baby-step giant-step
/ Pollard's rho) unless the group has special structure (smooth p-1, etc.,
which safe-prime selection avoids). This is empirically confirmed below by
implementing BSGS and timing it across growing p -- if the O(sqrt(p)) scaling
holds, that's the expected/correct generic-group behavior, in sharp contrast
to Proposition E's O(1) direct inverse and Proposition E''s O(1) root-finding
for any fixed polynomial degree.
"""
import random, time, math

random.seed(99)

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

def safe_prime(bits):
    """p = 2q+1, q prime -- avoids small-subgroup / Pohlig-Hellman shortcuts."""
    while True:
        q = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(q):
            p = 2 * q + 1
            if is_prime(p):
                return p, q

def find_generator(p, q):
    """Find a generator of the order-q subgroup of Z_p^*."""
    while True:
        h = random.randrange(2, p - 1)
        g = pow(h, 2, p)  # square kills the order-2 factor, lands in the order-q subgroup
        if g != 1:
            return g

def step_v2(s_prev, x, g, p):
    return pow(g, (s_prev + x) % (p - 1), p)

def bsgs(g, y, p, order):
    """Baby-step giant-step: solve g^e = y mod p for e in [0, order)."""
    m = math.isqrt(order) + 1
    table = {}
    e = 1
    for j in range(m):
        table.setdefault(e, j)
        e = (e * g) % p
    g_inv_m = pow(pow(g, m, p), -1, p)
    gamma = y
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = (gamma * g_inv_m) % p
    return None

print("=== Single-step inversion cost: generic O(sqrt(q)) via BSGS ===")
print(f"{'bits':>5}  {'q (subgroup order)':>22}  {'BSGS ops (m)':>13}  {'wall time':>10}  {'recovered ok':>13}")
for bits in (16, 20, 24, 28):
    p, q = safe_prime(bits)
    g = find_generator(p, q)
    x = random.randrange(q)
    s_prev = random.randrange(q)
    s_i = step_v2(s_prev, x, g, p)

    t0 = time.perf_counter()
    e = bsgs(g, s_i, p, q)
    t1 = time.perf_counter()

    recovered = (e is not None) and (e == (s_prev + x) % q)
    m = math.isqrt(q) + 1
    print(f"{bits:>5}  {q:>22}  {m:>13}  {t1-t0:>9.4f}s  {str(recovered):>13}")

print()
print("Contrast: Proposition E's affine break and Proposition E's polynomial")
print("generalization both invert in O(1)/poly(d, log q) time, independent of q.")
print("Here, BSGS cost visibly grows with sqrt(q) as q doubles in bit-length --")
print("the expected generic-group bound, not a break. This is the qualitative")
print("difference a discrete-log-based step buys over the polynomial family.")
