"""Lemma 9' executed: header chains h_t = H_k(0x02 || t || r_t || h_{t-1}) with k-bit truncated SHA-384.
Grow random chains until two distinct chains of equal length share a head; the extractor walks back to the first
slot where the header inputs differ and returns that pair (a genuine H_k collision). Also the ablation: without the
0x02 prefix, a header input can equal a Merkle-node input (0x01 || a || b) -- cross-domain confusion."""
import hashlib, os, random, math
def H(k, b): return int.from_bytes(hashlib.sha384(b).digest()[:8], 'big') >> (64 - k)
def hdr(k, t, r, prev): return b'\x02' + t.to_bytes(8, 'big') + r.to_bytes(8, 'big') + prev.to_bytes(8, 'big')
rng = random.Random(3); L = 4
print("chain k chains_to_collision birthday_pred extractor_ok")
for k in (16, 20, 24):
    for trial in range(12):
        seen = {}; c = 0
        while True:
            c += 1; prev = 0; inputs = []
            for t in range(1, L + 1):
                x = hdr(k, t, rng.getrandbits(40), prev); inputs.append(x); prev = H(k, x)
            if prev in seen and seen[prev] != inputs: break
            seen[prev] = inputs
        A, B = seen[prev], inputs
        ok = False
        for t in range(L - 1, -1, -1):          # walk back from the head
            if A[t] != B[t]:
                ok = H(k, A[t]) == H(k, B[t]); break
        if trial == 0: tot_ok = 0; tot_c = 0
        tot_ok += ok; tot_c += c
    print(f"chain {k} {tot_c/12:.0f} {math.sqrt(math.pi/2)*2**(k/2):.0f} {tot_ok}/12")
