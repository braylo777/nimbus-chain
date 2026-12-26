"""Lemma 9'' check: every hash input across the eight NIMBUS domains parses back to a unique (domain, fields).
encode: 0x00 op (1+|op|, |op| <= 96, injective op-encoding modeled by length-prefixed bytes)
        0x01 a||b (97) | 0x02 t||j||root||prev||acc (154) | 0x03 t||j (10) | 0x04 header (155) | 0x05 a||b (97)
        0x06 key||value (1+8+32 = 41) | 0x07 a||b (97)"""
import os, random
rng = random.Random(9)
LEN = {1: 97, 2: 154, 3: 10, 4: 155, 5: 97, 6: 41, 7: 97, 8: 58}
def enc(dom, f):
    if dom == 0: return b'\x00' + bytes([len(f)]) + f          # length-prefixed op encoding (injective)
    return bytes([dom]) + f
def parse(x):
    dom = x[0]
    if dom == 0:
        n = x[1]; assert len(x) == 2 + n; return (0, x[2:])
    assert len(x) == LEN[dom], (dom, len(x)); return (dom, x[1:])
seen = {}; N = 200000; coll = 0
for _ in range(N):
    dom = rng.randrange(9)
    f = os.urandom(rng.randrange(0, 97)) if dom == 0 else os.urandom(LEN[dom] - 1)
    x = enc(dom, f); assert parse(x) == (dom, f)
    if x in seen and seen[x] != (dom, f): coll += 1
    seen[x] = (dom, f)
# adversarial: try to make an input of one domain equal another's by construction (same bytes, different claimed domain)
cross = 0
for _ in range(50000):
    d1, d2 = rng.sample(range(1, 9), 2)
    x = enc(d1, os.urandom(LEN[d1] - 1))
    try:
        if parse(x)[0] == d2: cross += 1
    except AssertionError: pass
print(f"registry roundtrip {N}/{N} ok, distinct-input collisions {coll}, cross-domain reinterpretations {cross}/50000")
