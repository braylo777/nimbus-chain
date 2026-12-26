"""Proposition Q check: multi-target second-preimage search against truncated SHA-256 (k bits).
Targets = all internal-node values of R honest RFC-6962 trees with m leaves. Expected queries to first hit
= 2^k / T, T = R(2m-1) distinct targets (geometric)."""
import hashlib, os, random, statistics
def H(k, b): return int.from_bytes(hashlib.sha256(b).digest()[:4], 'big') >> (32 - k)
def tree_nodes(k, leaves):
    lvl = [H(k, b'\x00' + l) for l in leaves]; nodes = list(lvl)
    while len(lvl) > 1:
        lvl = [H(k, b'\x01' + a.to_bytes(4,'big') + b.to_bytes(4,'big')) for a, b in zip(lvl[::2], lvl[1::2])]
        nodes += lvl
    return nodes
rng = random.Random(7); k = 22
print("mt k R m T trials mean_queries predicted ratio")
for R, m in ((1, 8), (4, 8), (16, 8), (16, 32), (64, 32)):
    qs = []
    for t in range(40):
        targets = set()
        for _ in range(R): targets.update(tree_nodes(k, [os.urandom(16) for _ in range(m)]))
        q = 0
        while True:
            q += 1
            if H(k, b'\x01' + os.urandom(8)) in targets: break
        qs.append(q)
    T = R * (2*m - 1); pred = 2**k / T
    print(f"mt {k} {R} {m} {T} 40 {statistics.mean(qs):.0f} {pred:.0f} {statistics.mean(qs)/pred:.2f}")
