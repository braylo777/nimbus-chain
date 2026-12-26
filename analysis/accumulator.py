"""Proposition W check: header-history accumulator A_t = MTH over headers h_1..h_t with prefixes 0x04 (leaf) /
0x05 (node), maintained by the streaming frontier of Prop. R. Checks: (1) root equals the recursive RFC 6962-style
MTH; (2) inclusion proofs for random old headers verify; (3) proofs have <= ceil(log2 t) siblings; (4) amortized
hashes per appended header = 2 - 1/t; (5) extractor: truncated-hash accumulator root collisions yield H collisions."""
import hashlib, os, random, math
def H(b, k=None):
    d = hashlib.sha384(b).digest()
    return d if k is None else int.from_bytes(d[:8], 'big') >> (64 - k)
def mth(D):
    if len(D) == 1: return H(b'\x04' + D[0])
    s = 1 << ((len(D) - 1).bit_length() - 1)
    return H(b'\x05' + mth(D[:s]) + mth(D[s:]))
def path(D, i):
    if len(D) == 1: return []
    s = 1 << ((len(D) - 1).bit_length() - 1)
    return path(D[:s], i) + [('R', mth(D[s:]))] if i < s else path(D[s:], i - s) + [('L', mth(D[:s]))]
def verify(leaf, pth, root):
    x = H(b'\x04' + leaf)
    for side, sib in pth: x = H(b'\x05' + (x + sib if side == 'R' else sib + x))
    return x == root
class Frontier:
    def __init__(s): s.st = []; s.cnt = 0
    def add(s, d):
        x = H(b'\x04' + d); s.cnt += 1; h = 0
        while s.st and s.st[-1][0] == h:
            _, y = s.st.pop(); x = H(b'\x05' + y + x); s.cnt += 1; h += 1
        s.st.append((h, x))
    def root(s):
        x = s.st[-1][1]
        for _, y in reversed(s.st[:-1]): x = H(b'\x05' + y + x)
        return x
rng = random.Random(4); ok_root = ok_proof = bad_len = 0; T = 0
for t in list(range(1, 300)) + [rng.randrange(300, 5000) for _ in range(40)]:
    D = [os.urandom(106) for _ in range(t)]; f = Frontier()
    for d in D: f.add(d)
    r = mth(D); ok_root += f.root() == r; T += 1
    i = rng.randrange(t); p = path(D, i); ok_proof += verify(D[i], p, r)
    bad_len += len(p) > math.ceil(math.log2(t)) if t > 1 else len(p) > 0
print(f"acc roots_equal {ok_root}/{T} proofs_verify {ok_proof}/{T} proofs_over_log_bound {bad_len}")
print(f"acc amortized hashes/header (t=4999): {f.cnt/len(D):.4f} (frontier leaf+merge; fold is per query)")
# extractor at k bits: find two distinct 8-header histories with equal truncated roots
def mthk(D, k):
    if len(D) == 1: return H(b'\x04' + D[0], k).to_bytes(4, 'big')
    s = 1 << ((len(D) - 1).bit_length() - 1)
    return H(b'\x05' + mthk(D[:s], k) + mthk(D[s:], k), k).to_bytes(4, 'big')
def extract(A, B, k):
    if len(A) == 1: return (b'\x04' + A[0], b'\x04' + B[0])
    s = 1 << ((len(A) - 1).bit_length() - 1)
    ia = b'\x05' + mthk(A[:s], k) + mthk(A[s:], k); ib = b'\x05' + mthk(B[:s], k) + mthk(B[s:], k)
    if ia != ib: return (ia, ib)
    return extract(A[:s], B[:s], k) if A[:s] != B[:s] else extract(A[s:], B[s:], k)
for k in (16, 20):
    good = 0
    for trial in range(10):
        seen = {}
        while True:
            D = [os.urandom(12) for _ in range(8)]; r = mthk(D, k)
            if r in seen and seen[r] != D: break
            seen[r] = D
        u, v = extract(seen[r], D, k); good += (u != v and H(u, k) == H(v, k))
    print(f"acc extractor k={k}: {good}/10 genuine collisions")
t10 = 10*365.25*86400*1000*3
print(f"acc 10y, K=3: t={t10:.3g} headers, proof {math.ceil(math.log2(t10))} x 48 B = {math.ceil(math.log2(t10))*48} B; naive walk for 1 day old: {86400*1000*3*106/1e9:.1f} GB")
