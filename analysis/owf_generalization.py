"""
Does a 'fix' within the same family help? Test whether replacing the affine
step (degree 1, Proposition E) with a naive quadratic step (degree 2,
non-bijective, 2-to-1 generically) resists single-step inversion.

Claim tested: ANY bounded-degree univariate polynomial step over F_q is
efficiently invertible via finite-field root-finding (Tonelli-Shanks for
degree 2; Berlekamp/Cantor-Zassenhaus in general), independent of which
polynomial is chosen. So non-bijectivity (2-to-1 instead of 1-to-1) does not
by itself defeat single-step inversion -- it just means ~2 candidates come
back instead of exactly 1, still found in polynomial time.
"""
import random

random.seed(7)

def next_prime(n):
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
    n += 1
    if n % 2 == 0: n += 1
    while not is_prime(n): n += 2
    return n

Q = next_prime(2**61)

def tonelli_shanks(n, p):
    """Modular square root: return r with r*r = n mod p, or None if no root."""
    n %= p
    if n == 0: return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None  # n is not a quadratic residue mod p
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2; s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(n, q, p), pow(n, (q + 1) // 2, p)
    while t != 1:
        i, temp = 0, t
        while temp != 1:
            temp = (temp * temp) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, (b * b) % p, (t * b * b) % p, (r * b) % p
    return r

def quad_step(s, x, p, q=Q):
    """Candidate 'fix': quadratic, not affine -- non-bijective (2-to-1 generically)."""
    return (s * s + x * s + p) % q

def quad_invert(s_i, x, p, q=Q):
    """Solve s_{i-1}^2 + x*s_{i-1} + (p - s_i) = 0 mod q via the quadratic formula."""
    a, b, c = 1, x, (p - s_i) % q
    disc = (b * b - 4 * a * c) % q
    root = tonelli_shanks(disc, q)
    if root is None:
        return []
    inv2a = pow(2 * a, -1, q)
    r1 = ((-b + root) * inv2a) % q
    r2 = ((-b - root) * inv2a) % q
    return list({r1, r2})

print("=== Does a quadratic (non-bijective) step resist single-step inversion? ===")
trials = 50_000
found = 0
exact = 0
no_root = 0
for _ in range(trials):
    s_prev = random.randrange(Q)
    x = random.randrange(Q)
    p = random.randrange(Q)
    s_i = quad_step(s_prev, x, p)
    candidates = quad_invert(s_i, x, p)
    if not candidates:
        no_root += 1
        continue
    found += 1
    if s_prev in candidates:
        exact += 1

print(f"trials={trials}")
print(f"cases with no real root (disc is a non-residue): {no_root}  "
      f"({no_root/trials*100:.2f}% -- expected ~50%, since a random element of F_q "
      f"is a QR with probability ~1/2)")
print(f"cases where root-finding succeeded: {found}")
print(f"original s_{{i-1}} was among the ≤2 candidates returned: {exact}/{found} "
      f"({exact/found*100 if found else 0:.2f}%)")
print()
print("Interpretation: non-bijectivity (2-to-1) does not defeat inversion -- Tonelli-Shanks")
print("finds the (≤2) preimages of ANY quadratic step in the same poly(log q) time as the")
print("affine case's direct modular inverse. The obstruction Proposition E identified is not")
print("specific to the affine map; it is a property of low-degree polynomials over F_q in")
print("general (finite-field root-finding is polynomial-time for any fixed degree -- Berlekamp")
print("[18] / Cantor-Zassenhaus factorization). A fix has to leave this family, not tweak the")
print("degree within it.")
