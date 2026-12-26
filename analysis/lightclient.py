"""Build and verify real Proposition V + W proofs: 17 Ed25519 signatures over a 154-byte header, an 11-level
SHA-384 batch path, a 40-level accumulator path. Reports serialized size and verification time (1 core)."""
import hashlib, os, time, statistics, math
from nacl.signing import SigningKey
H = lambda b: hashlib.sha384(b).digest()
n, q = 21, 17
keys = [SigningKey.generate() for _ in range(n)]
x = os.urandom(96)
path = [os.urandom(48) for _ in range(11)]; sides = [os.urandom(1)[0] & 1 for _ in range(11)]
acc = [os.urandom(48) for _ in range(40)]; asides = [os.urandom(1)[0] & 1 for _ in range(40)]
def fold(leaf_digest, pth, sd, pre):
    h = leaf_digest
    for s_, sib in zip(sd, pth): h = H(pre + (h + sib if s_ else sib + h))
    return h
root = fold(H(b'\x00' + x), path, sides, b'\x01')
hdr = b'\x02' + (123456789).to_bytes(8, 'big') + b'\x01' + root + os.urandom(48) + os.urandom(48)
assert len(hdr) == 154
sigs = [keys[i].sign(H(hdr)).signature for i in range(q)]
vks = [k.verify_key for k in keys]
A = fold(H(b'\x04' + hdr), acc, asides, b'\x05')
size = len(x) + 11*48 + 154 + q*64 + math.ceil(n/8) + 40*48
def verify():
    r = fold(H(b'\x00' + x), path, sides, b'\x01'); assert hdr[10:58] == r
    m = H(hdr)
    for i in range(q): vks[i].verify(m, sigs[i])
    assert fold(H(b'\x04' + hdr), acc, asides, b'\x05') == A
ts = []
for _ in range(400):
    t0 = time.perf_counter(); verify(); ts.append((time.perf_counter() - t0) * 1000)
ts.sort()
hs = []
for _ in range(2000):
    t0 = time.perf_counter(); fold(H(b'\x00' + x), path, sides, b'\x01'); fold(H(b'\x04' + hdr), acc, asides, b'\x05'); hs.append((time.perf_counter()-t0)*1e6)
print(f"lc proof bytes (V+W, n=21) = {size}  verify median {statistics.median(ts):.3f} ms p99 {ts[int(.99*len(ts))]:.3f} ms  "
      f"hash part median {statistics.median(hs):.1f} us ({11+40+3} SHA-384 incl. python overhead)")
