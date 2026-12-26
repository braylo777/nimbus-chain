"""Proposition R check: streaming (frontier) Merkle root == RFC 6962 MTH for every m, and the number of
hashes left on the critical path after the last leaf arrives is <= floor(log2 m) + 1 (leaf hash included)."""
import hashlib, os, random, math
def h(b): return hashlib.sha256(b).digest()
def mth(D):  # RFC 6962 section 2.1
    if len(D) == 1: return h(b'\x00' + D[0])
    k = 1 << ((len(D) - 1).bit_length() - 1)
    return h(b'\x01' + mth(D[:k]) + mth(D[k:]))
class Stream:
    def __init__(s): s.st = []; s.n = 0; s.cnt = 0
    def add(s, d):
        x = h(b'\x00' + d); s.cnt += 1; s.n += 1; ht = 0
        while s.st and s.st[-1][0] == ht:
            _, y = s.st.pop(); x = h(b'\x01' + y + x); s.cnt += 1; ht += 1
        s.st.append((ht, x))
    def root(s):
        x = s.st[-1][1]
        for _, y in reversed(s.st[:-1]): x = h(b'\x01' + y + x); s.cnt += 1
        return x
rng = random.Random(11); bad = 0; worst = 0; tot = 0
ms = list(range(1, 1025)) + [rng.randrange(1025, 20000) for _ in range(200)]
for m in ms:
    D = [os.urandom(rng.randrange(1, 40)) for _ in range(m)]
    s = Stream()
    for d in D[:-1]: s.add(d)
    c0 = s.cnt; s.add(D[-1]); r = s.root(); crit = s.cnt - c0
    bad += r != mth(D); tot += s.cnt == 2*m - 1
    worst = max(worst, crit - (int(math.log2(m)) + 1))
print(f"stream m-values={len(ms)} mismatches={bad} total-hash-count==2m-1: {tot}/{len(ms)} "
      f"max(crit - (floor(log2 m)+1))={worst}")
m = 4096; th = 0.231e-3
print(f"stream m=4096 crit hashes<= {int(math.log2(m))+1} -> {(int(math.log2(m))+1)*th*1000:.2f} us (t_h=0.231us)")
for k in (1, 2, 4, 8):
    print(f"stream throughput k={k}: (2m-1)t_h/k = {(2*m-1)*th/k:.3f} ms per 4096-op batch")
