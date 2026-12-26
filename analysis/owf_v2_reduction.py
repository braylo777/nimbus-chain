"""
Candidate v2 (Proposition G): s_i = g^((s_{i-1} + x_i) mod q) mod p, g of prime order q, p = 2q+1.

Three claims tested here:

(A) Theorem H -- inverting v2 is EXACTLY as hard as the discrete log problem (DLP)
    in <g>, independent of chain length m.
    (<=) Given a DLP oracle: pick x_1..x_{m-1} arbitrarily, run forward to s_{m-1},
         compute e = log_g(s_m), set x_m = (e - s_{m-1}) mod q. One DLP, any m.
    (=>) Given a v2 inverter: embed a DLP instance y as the target s_m; any preimage
         x' yields log_g(y) = (s'_{m-1} + x'_m) mod q.
    Empirical check: preimage attack cost is flat in m (one BSGS call per attack).

(B) Proposition I -- v2 is NOT collision resistant: for m >= 2, collisions cost
    O(m) exponentiations and touch no hardness assumption at all. Given x, pick any
    x'_1..x'_{m-1} != x's, run forward to s'_{m-1}, set
    x'_m = (s_{m-1} + x_m - s'_{m-1}) mod q. Demonstrated at a 128-bit safe prime.

(C) Contrast -- Chaum-van Heijst-Pfitzmann (CvHP) compression h(a,b) = g^a * h^b mod p
    IS provably collision resistant under DLP: any collision reveals log_g(h).
    Demonstrated at toy scale: find a collision by birthday search, recover log_g(h),
    check it against the secret used to build h.
"""
import random, math, time

random.seed(8675309)

def is_prime(k, rounds=24):
    if k < 2: return False
    for sp in (2,3,5,7,11,13,17,19,23,29,31,37):
        if k % sp == 0: return k == sp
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
    while True:
        q = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if q % 3 == 1:  # q ≡ 1 mod 3 makes 2q+1 divisible by 3; skip
            continue
        if is_prime(q) and is_prime(2 * q + 1):
            return 2 * q + 1, q

def gen_order_q(p):
    while True:
        g = pow(random.randrange(2, p - 1), 2, p)
        if g != 1:
            return g

def step(s, x, g, p, q):
    return pow(g, (s + x) % q, p)

def chain(s0, xs, g, p, q):
    s = s0
    for x in xs:
        s = step(s, x, g, p, q)
    return s

def bsgs(g, y, p, q):
    m = math.isqrt(q) + 1
    table, e = {}, 1
    for j in range(m):
        table.setdefault(e, j)
        e = (e * g) % p
    factor = pow(pow(g, m, p), -1, p)
    gamma = y
    for i in range(m):
        if gamma in table:
            return (i * m + table[gamma]) % q, m + i
        gamma = (gamma * factor) % p
    return None, None

# ---------------------------------------------------------------- (A)
print("=== (A) Theorem H: preimage via last-block freedom -- one DLP regardless of m ===")
p, q = safe_prime(32)
g = gen_order_q(p)
print(f"q: {q.bit_length()}-bit, p = 2q+1")
print(f"{'m':>4}  {'DLP calls':>9}  {'group ops (BSGS)':>17}  {'wall time':>10}  {'valid preimage':>15}  {'equals secret':>14}")
for m in (2, 4, 8, 16, 64):
    s0 = random.randrange(1, p)
    secret = [random.randrange(q) for _ in range(m)]
    target = chain(s0, secret, g, p, q)
    t0 = time.perf_counter()
    xs = [random.randrange(q) for _ in range(m - 1)]
    s_prev = chain(s0, xs, g, p, q)
    e, ops = bsgs(g, target, p, q)
    x_last = (e - s_prev) % q
    found = xs + [x_last]
    t1 = time.perf_counter()
    ok = chain(s0, found, g, p, q) == target
    print(f"{m:>4}  {1:>9}  {ops:>17,}  {t1-t0:>9.3f}s  {str(ok):>15}  {str(found == secret):>14}")

# ---------------------------------------------------------------- (B)
print("\n=== (B) Proposition I: collisions for free, no hardness assumption touched ===")
t0 = time.perf_counter()
P, Q = safe_prime(128)
t_gen = time.perf_counter() - t0
G = gen_order_q(P)
print(f"q: {Q.bit_length()}-bit safe-prime subgroup (generated in {t_gen:.1f}s)")
trials, found_all = 1000, True
t0 = time.perf_counter()
for _ in range(trials):
    m = 8
    s0 = random.randrange(1, P)
    x = [random.randrange(Q) for _ in range(m)]
    s_prev = chain(s0, x[:-1], G, P, Q)
    x2 = [random.randrange(Q) for _ in range(m - 1)]
    s2_prev = chain(s0, x2, G, P, Q)
    x2.append((s_prev + x[-1] - s2_prev) % Q)
    if not (x2 != x and chain(s0, x2, G, P, Q) == chain(s0, x, G, P, Q)):
        found_all = False
t1 = time.perf_counter()
print(f"{trials} collisions attempted at m=8: all valid and distinct = {found_all}; "
      f"{(t1-t0)/trials*1000:.2f} ms per collision (O(m) exponentiations, zero DLP calls)")

# ---------------------------------------------------------------- (C)
print("\n=== (C) Contrast: Chaum-van Heijst-Pfitzmann, h(a,b) = g^a h^b mod p ===")
p3, q3 = safe_prime(28)
g3 = gen_order_q(p3)
secret_log = random.randrange(1, q3)
h3 = pow(g3, secret_log, p3)  # log_g(h) = secret_log, unknown to the collision-finder
seen, tries = {}, 0
t0 = time.perf_counter()
while True:
    tries += 1
    a, b = random.randrange(q3), random.randrange(q3)
    out = (pow(g3, a, p3) * pow(h3, b, p3)) % p3
    if out in seen and seen[out] != (a, b):
        a2, b2 = seen[out]
        break
    seen[out] = (a, b)
t1 = time.perf_counter()
# g^a h^b = g^a2 h^b2  =>  a + L*b = a2 + L*b2 (mod q)  =>  L = (a - a2) / (b2 - b)
recovered = ((a - a2) * pow((b2 - b) % q3, -1, q3)) % q3
print(f"q: {q3.bit_length()}-bit. Birthday collision after {tries:,} evaluations "
      f"(sqrt(q) ≈ {math.isqrt(q3):,}) in {t1-t0:.2f}s")
print(f"log_g(h) recovered from the collision: {recovered}; true secret: {secret_log}; "
      f"match = {recovered == secret_log}")
print("=> a CvHP collision IS a DLP solution: collision resistance reduces to DLP. v2 has no such reduction.")
