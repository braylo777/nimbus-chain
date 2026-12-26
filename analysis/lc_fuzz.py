"""Negative test for Props. V + W: mutate one random byte (or swap/drop a component) of a valid proof and check the
verifier rejects. Also: 1-signature-short certificates, duplicated signer, wrong signer bitmap, cross-domain replay
(accumulator path presented as batch path, header presented with prefix 0x01)."""
import hashlib, os, random
from nacl.signing import SigningKey
from nacl.exceptions import BadSignatureError
H = lambda b: hashlib.sha384(b).digest()
rng = random.Random(8); n, q = 21, 17
keys = [SigningKey.generate() for _ in range(n)]; vks = [k.verify_key for k in keys]
def fold(d, pth, sd, pre):
    for s_, sib in zip(sd, pth): d = H(pre + (d + sib if s_ else sib + d))
    return d
def make():
    x = os.urandom(96); path = [os.urandom(48) for _ in range(11)]; sides = [rng.getrandbits(1) for _ in range(11)]
    root = fold(H(b'\x00' + x), path, sides, b'\x01')
    hdr = b'\x02' + rng.getrandbits(63).to_bytes(8, 'big') + b'\x01' + root + os.urandom(96)
    signers = sorted(rng.sample(range(n), q)); m = H(hdr)
    sigs = [keys[i].sign(m).signature for i in signers]
    acc = [os.urandom(48) for _ in range(40)]; asides = [rng.getrandbits(1) for _ in range(40)]
    A = fold(H(b'\x04' + hdr), acc, asides, b'\x05')
    return dict(x=x, path=path, sides=sides, hdr=hdr, signers=signers, sigs=sigs, acc=acc, asides=asides), A
def verify(p, A):
    if p['hdr'][0] != 2 or len(p['hdr']) != 154: return False
    if fold(H(b'\x00' + p['x']), p['path'], p['sides'], b'\x01') != p['hdr'][10:58]: return False
    if len(set(p['signers'])) < q or len(p['sigs']) != len(p['signers']): return False
    m = H(p['hdr'])
    try:
        for i, s in zip(p['signers'], p['sigs']): vks[i].verify(m, s)
    except BadSignatureError: return False
    return fold(H(b'\x04' + p['hdr']), p['acc'], p['asides'], b'\x05') == A
def flip(b): i = rng.randrange(len(b)); return b[:i] + bytes([b[i] ^ (1 << rng.randrange(8))]) + b[i+1:]
ok = sum(verify(*make()) for _ in range(200)); print(f"lcfuzz valid proofs accepted: {ok}/200")
cases = {}; N = 0
for trial in range(6000):
    p, A = make(); kind = rng.choice(['x', 'path', 'hdr', 'sig', 'acc', 'side', 'short', 'dupsigner', 'wrongsigner', 'crossdomain', 'hdrprefix'])
    if kind == 'x': p['x'] = flip(p['x'])
    elif kind == 'path': j = rng.randrange(11); p['path'][j] = flip(p['path'][j])
    elif kind == 'hdr': p['hdr'] = flip(p['hdr'])
    elif kind == 'sig': j = rng.randrange(q); p['sigs'][j] = flip(p['sigs'][j])
    elif kind == 'acc': j = rng.randrange(40); p['acc'][j] = flip(p['acc'][j])
    elif kind == 'side': j = rng.randrange(11); p['sides'][j] ^= 1
    elif kind == 'short': p['signers'] = p['signers'][:-1]; p['sigs'] = p['sigs'][:-1]
    elif kind == 'dupsigner': p['signers'][-1] = p['signers'][0]; p['sigs'][-1] = p['sigs'][0]
    elif kind == 'wrongsigner': j = rng.randrange(q); p['signers'][j] = next(i for i in range(n) if i not in p['signers'])
    elif kind == 'crossdomain': p['path'], p['sides'] = p['acc'][:11], p['asides'][:11]
    elif kind == 'hdrprefix': p['hdr'] = b'\x01' + p['hdr'][1:]
    acc_ = verify(p, A); cases.setdefault(kind, [0, 0]); cases[kind][0] += acc_; cases[kind][1] += 1; N += 1
print("lcfuzz mutated proofs accepted: " + ", ".join(f"{k} {v[0]}/{v[1]}" for k, v in sorted(cases.items())))
print(f"lcfuzz total accepted {sum(v[0] for v in cases.values())}/{N}")
