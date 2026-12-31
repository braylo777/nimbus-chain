"""Executed check of Lemma 9'' for the engine and light-client domains 0x09-0x13, using only the paper's layout table.
1. Every code-produced input (registry_vectors.json, emitted by nimbus-core's registry_vectors test) parses under its
   table layout, consuming every byte; re-encoding gives the same bytes; SHA-384(input) equals the code's digest.
   Every domain in the table has at least one code-produced input (0x0B: the journal file of step 2).
2. The code's journal file parses as records len||seq||slot||entry||chain, and the chain recomputed from
   H(0x0B||"genesis") matches every stored link and the checkpoint's journal head.
3. 25,000 random field tuples per domain (275,000 inputs): decode(encode(x)) = x, and no two distinct tuples share
   an input. Layouts shared across domains are reported: there only the domain byte separates them.
"""
import hashlib, json, random, struct, sys
random.seed(2026)
A = sys.argv[1] if len(sys.argv) > 1 else "."
H = lambda b: hashlib.sha384(b).digest()

class Bad(Exception): pass
class R:
    def __init__(s, b): s.b, s.i = b, 0
    def take(s, n):
        if s.i + n > len(s.b): raise Bad("short")
        v = s.b[s.i:s.i + n]; s.i += n; return v
    def u(s, n): return int.from_bytes(s.take(n), "big")
    def end(s):
        if s.i != len(s.b): raise Bad("trailing")

def U(v, n): return v.to_bytes(n, "big")

# --- layouts: parse(body) -> tuple, enc(tuple) -> body -------------------------------------------------------
def p09(b):
    r = R(b); f = (r.u(4), r.u(4), r.u(1), r.u(8), r.u(8), r.u(1), r.u(8), r.u(8), r.u(1)); r.end()
    if f[2] > 1 or f[5] > 3 or f[8] != 0 or f[3] == 0 or f[4] == 0: raise Bad("field")
    return f
def e09(f): return U(f[0],4)+U(f[1],4)+U(f[2],1)+U(f[3],8)+U(f[4],8)+U(f[5],1)+U(f[6],8)+U(f[7],8)+U(f[8],1)
def p0A(b):
    r = R(b); f = (r.u(4), r.u(8), r.u(8), r.u(8)); r.end(); return f
def e0A(f): return U(f[0],4)+U(f[1],8)+U(f[2],8)+U(f[3],8)
def p0C(b):
    r = R(b); f = (r.u(8), r.u(8), r.take(48), r.take(48), r.u(8)); r.end(); return f
def e0C(f): return U(f[0],8)+U(f[1],8)+f[2]+f[3]+U(f[4],8)
def p0E(b):
    r = R(b); f = (r.take(48), r.take(48)); r.end(); return f
def e0E(f): return f[0] + f[1]
def p0F(b):
    r = R(b); f = (r.u(1), r.u(4), r.u(4), r.u(8), r.u(8), r.u(8), r.u(16), r.u(16)); r.end()
    k, oid, base, quote = f[0], f[5], f[6], f[7]
    if not ((k == 0 and oid and not base and not quote) or (k == 1 and not oid and (base or quote))): raise Bad("field")
    return f
def e0F(f): return U(f[0],1)+U(f[1],4)+U(f[2],4)+U(f[3],8)+U(f[4],8)+U(f[5],8)+U(f[6],16)+U(f[7],16)
def p10(b):
    r = R(b); f = (r.u(1), r.take(32), r.u(8), r.u(4), r.u(4), r.u(16), r.u(16), r.take(32)); r.end()
    k, mkt, base, quote, key = f[0], f[3], f[5], f[6], f[7]
    if not ((k == 0 and key == bytes(32) and (base or quote)) or (k == 1 and mkt == 0 and not base and not quote)): raise Bad("field")
    return f
def e10(f): return U(f[0],1)+f[1]+U(f[2],8)+U(f[3],4)+U(f[4],4)+U(f[5],16)+U(f[6],16)+f[7]
def p0D(b):  # receipt: self-delimiting (tags, counts, flags)
    r = R(b); out = [r.u(8)]
    src = r.u(1); out.append(src)
    if src == 0: out += [r.u(8), r.take(48)]
    elif src == 1: out += [r.u(8)]
    elif src == 2: out += [r.u(8), r.u(8)]
    else: raise Bad("src")
    out.append(r.u(4))
    mf = r.u(1); out.append(mf)
    if mf == 1: out.append(r.u(4))
    elif mf != 0: raise Bad("mflag")
    st = r.u(1); out.append(st)
    if st == 0:
        out += [r.u(8), r.u(8), r.u(16), r.u(16), r.u(8), r.u(4)]   # id, filled, notional, fees, resting, stp
        n = r.u(4); out.append(n)
        out += [(r.u(8), r.u(4), r.u(8), r.u(8), r.u(16), r.u(16), r.u(16)) for _ in range(n)]  # + taker fee, maker fee, maker rebate
    elif st == 1: out += [r.u(8), r.u(8)]
    elif st in (2, 3): out += [r.u(16), r.u(16)]
    elif st == 4: pass
    elif st == 5: out.append(r.u(1))
    elif st == 6: out += [r.u(8), r.u(8), r.u(8), r.u(16), r.u(16)]   # order, price, qty, maker fee, rebate
    else: raise Bad("status")
    bf = r.u(1); out.append(bf)
    if bf == 1: out += [r.u(16) for _ in range(4)]
    elif bf != 0: raise Bad("bflag")
    r.end(); return tuple(out)
def e0D(f):
    f = list(f); o = U(f.pop(0),8); src = f.pop(0); o += U(src,1)
    if src == 0: o += U(f.pop(0),8) + f.pop(0)
    elif src == 1: o += U(f.pop(0),8)
    else: o += U(f.pop(0),8) + U(f.pop(0),8)
    o += U(f.pop(0),4); mf = f.pop(0); o += U(mf,1)
    if mf: o += U(f.pop(0),4)
    st = f.pop(0); o += U(st,1)
    if st == 0:
        o += U(f.pop(0),8)+U(f.pop(0),8)+U(f.pop(0),16)+U(f.pop(0),16)+U(f.pop(0),8)+U(f.pop(0),4); n = f.pop(0); o += U(n,4)
        for _ in range(n):
            a,b,c,d,tf,mf2,rb2 = f.pop(0); o += U(a,8)+U(b,4)+U(c,8)+U(d,8)+U(tf,16)+U(mf2,16)+U(rb2,16)
    elif st == 1: o += U(f.pop(0),8)+U(f.pop(0),8)
    elif st in (2,3): o += U(f.pop(0),16)+U(f.pop(0),16)
    elif st == 5: o += U(f.pop(0),1)
    elif st == 6: o += U(f.pop(0),8)+U(f.pop(0),8)+U(f.pop(0),8)+U(f.pop(0),16)+U(f.pop(0),16)
    bf = f.pop(0); o += U(bf,1)
    if bf: o += b"".join(U(f.pop(0),16) for _ in range(4))
    return o
ENTRY_LEN = {0: 140, 1: 162, 3: 0}
def entry_len_ok(e):
    k = e[0]
    if k in ENTRY_LEN: return len(e) - 1 == ENTRY_LEN[k]
    if k == 2: return len(e) >= 1 + 113 + 2 and len(e) == 1 + 113 + 2 + e[1 + 113] * 66
    return False
def p0B(b):  # chain link: prev (48) || len (2) || seq (8) || slot (8) || entry (len)
    r = R(b); prev = r.take(48); n = r.u(2); seq = r.u(8); slot = r.u(8); e = r.take(n); r.end()
    if n == 0 or not entry_len_ok(e): raise Bad("entry")
    return (prev, n, seq, slot, e)
def e0B(f): return f[0] + U(f[1],2) + U(f[2],8) + U(f[3],8) + f[4]

def p11(b):  # replication statement: role (1) || replica (2) || from len (8) || from head (48) || to len (8) || to head (48)
    r = R(b); f = (r.u(1), r.u(2), r.u(8), r.take(48), r.u(8), r.take(48)); r.end()
    if f[0] > 2: raise Bad("role")
    return f
def e11(f): return U(f[0],1) + U(f[1],2) + U(f[2],8) + f[3] + U(f[4],8) + f[5]

def p12(b):  # replay-state snapshot: a flat list of (width, value) fields; every count bounds a list
    r = R(b); f = []
    def u(n): v = r.u(n); f.append((n, v)); return v
    def t(n): v = r.take(n); f.append((-n, v)); return v
    def flag_then(n):  # flag (1) || value (n): flag 0 requires value 0
        fl = u(1); v = u(n)
        if fl > 1 or (fl == 0 and v != 0): raise Bad("flag")
    def asc(keys):
        if any(a >= b for a, b in zip(keys, keys[1:])): raise Bad("order")
    if u(1) != 1: raise Bad("version")
    flag_then(8)                                          # last slot?
    u(8); t(48); u(8)                                     # journal len, head, bytes
    flag_then(8)                                          # admission: max life?
    thr = u(4); nb = u(4)
    if nb > 16 or not ((nb == 0 and thr == 0) or 1 <= thr <= nb): raise Bad("bridge")
    for _ in range(nb): t(32)
    fl = u(1); a, b2 = u(16), u(16)
    if fl > 1 or (fl == 0 and (a or b2)): raise Bad("cap")
    u(8)                                                  # cap slot
    for width in ((4, 16, 16), (4, -32), (4, 8), (-32, 8)):  # deposits, keys, nonces, references
        ks = []
        for _ in range(u(4)):
            k = u(width[0]) if width[0] > 0 else t(-width[0]); ks.append(k)
            for w in width[1:]: u(w) if w > 0 else t(-w)
        asc(ks)
    for _ in range(u(4)):                                 # markets
        u(8); u(16); u(16); u(2); u(2); u(4); u(2)        # next id, supply, fees
        ks = []
        for _ in range(u(4)): ks.append(u(4)); [u(16) for _ in range(4)]
        asc(ks)
        for _side in range(2):
            ps = []
            for _ in range(u(4)): ps.append(u(8)); u(8); u(4); u(8)
            if any(a > b for a, b in zip(ps, ps[1:])): raise Bad("price order")
    ks = []
    for _ in range(u(4)): ks.append((u(8), u(4), u(8))); u(4)   # expiries
    asc(ks)
    for _ in range(u(4)): t(CK_BODY)                      # window of checkpoint bodies
    r.end(); return tuple(f)
def e12(f): return b"".join(v if w < 0 else U(v, w) for w, v in f)
CK_BODY = 120

def p13(b):  # validator-set context, two layouts that the length separates (8 + 32n = 160 has no integer solution):
    r = R(b)  # bound vote: genesis (48) || epoch (8) || set root (48) || batch size (8) || header digest (48)
    if len(b) == 160: f = ("vote", r.take(48), r.u(8), r.take(48), r.u(8), r.take(48))
    else:     # set root: n (8) || key_0 (32) || ... || key_{n-1} (32)
        n = r.u(8)
        if n == 0 or len(b) != 8 + 32 * n: raise Bad("keys")
        f = ("set", n) + tuple(r.take(32) for _ in range(n))
    r.end(); return f
def e13(f):
    if f[0] == "vote": return f[1] + U(f[2],8) + f[3] + U(f[4],8) + f[5]
    return U(f[1],8) + b"".join(f[2:])

LAYOUT = {0x09: (p09, e09), 0x0A: (p0A, e0A), 0x0B: (p0B, e0B), 0x0C: (p0C, e0C), 0x0D: (p0D, e0D),
          0x0E: (p0E, e0E), 0x0F: (p0F, e0F), 0x10: (p10, e10), 0x11: (p11, e11),
          0x12: (p12, e12), 0x13: (p13, e13)}

# 1. code vectors
V = json.load(open(f"{A}/registry_vectors.json"))
ok = 0
for v in V["vectors"]:
    inp = bytes.fromhex(v["input"]); d = inp[0]; parse, enc = LAYOUT[d]
    f = parse(inp[1:]); assert enc(f) == inp[1:], v["name"]; assert H(inp).hex() == v["digest"], v["name"]; ok += 1
assert {bytes.fromhex(v["input"])[0] for v in V["vectors"]} | {0x0B} == set(LAYOUT), "a domain has no code vector"
print(f"code vectors: {ok}/{len(V['vectors'])} parse under the table layout, re-encode exactly, digests match")

# 2. journal chain
J = bytes.fromhex(V["journal_hex"]); head = H(b"\x0b" + b"genesis"); i = off = 0
while off < len(J):
    n = int.from_bytes(J[off:off+2], "big"); payload = J[off:off + 18 + n]; link = J[off + 18 + n: off + 66 + n]
    f = p0B(head + payload); assert f[2] == i
    head = H(b"\x0b" + head + payload); assert head == link, f"link {i}"; off += 66 + n; i += 1
assert head.hex() == V["journal_head"] == V["checkpoint_journal_head"]
print(f"journal: {i} records re-chained from genesis; head equals the stored head and the signed checkpoint's")
sv = next(v for v in V["vectors"] if v["name"] == "replay snapshot"); sb = bytes.fromhex(sv["input"])[1:]
ck = bytes.fromhex(next(v for v in V["vectors"] if v["name"] == "checkpoint")["input"])[1:]
assert int.from_bytes(sb[10:18], "big") == i and sb[18:66].hex() == V["journal_head"] and int.from_bytes(sb[66:74], "big") == len(J)
assert sb[-CK_BODY:] == ck and int.from_bytes(sb[-CK_BODY - 4:-CK_BODY], "big") == 1
print(f"snapshot: anchors at the journal's {i} records / head / {len(J)} bytes and carries the signed checkpoint's body")

# 3. random injectivity
def rb(n): return bytes(random.getrandbits(8) for _ in range(n))
def rnd(d):
    r = random.getrandbits
    if d == 0x09: return (r(32), r(32), r(1), r(64) or 1, r(64) or 1, random.randint(0, 3), r(64), r(64), 0)
    if d == 0x0A: return (r(32), r(64), r(64), r(64))
    if d == 0x0C: return (r(64), r(64), rb(48), rb(48), r(64))
    if d == 0x0E: return (rb(48), rb(48))
    if d == 0x11: return (random.choice([0, 1, 2]), r(16), r(64), rb(48), r(64), rb(48))
    if d == 0x0F: return (0, r(32), r(32), r(64), r(64), r(64) or 1, 0, 0) if r(1) else (1, r(32), r(32), r(64), r(64), 0, r(128) or 1, r(128))
    if d == 0x10:
        return (0, rb(32), r(64), r(32), r(32), r(128) or 1, r(128), bytes(32)) if r(1) else (1, rb(32), r(64), 0, r(32), 0, 0, rb(32))
    if d == 0x0B:
        k = random.choice([0, 1, 2, 3])
        body = {0: rb(140), 1: rb(162), 3: b""}.get(k)
        if k == 2: m = random.randint(0, 16); body = rb(113) + bytes([m]) + rb(66 * m) + b"\x01"
        e = bytes([k]) + body
        return (rb(48), len(e), r(64), r(64), e)
    if d == 0x12:
        body = bytes([1, 1]) + U(r(64), 8) + U(r(64), 8) + rb(48) + U(r(64), 8)
        body += bytes([1]) + U(r(64), 8)
        nb = random.randint(0, 3); body += U(nb and random.randint(1, nb), 4) + U(nb, 4) + rb(32 * nb)
        body += bytes([1]) + rb(32) + U(r(64), 8)
        for widths in ((4, 16, 16), (4, 32), (4, 8), (32, 8)):
            n = random.randint(0, 3); ks = sorted(random.sample(range(2 ** 30), n)); body += U(n, 4)
            for k in ks: body += U(k, widths[0]) + b"".join(rb(w) for w in widths[1:])
        m = random.randint(0, 2); body += U(m, 4)
        for _ in range(m):
            body += rb(8) + rb(32) + rb(10)
            n = random.randint(0, 3); body += U(n, 4) + b"".join(U(k, 4) + rb(64) for k in sorted(random.sample(range(2 ** 30), n)))
            for _side in range(2):
                n = random.randint(0, 3); body += U(n, 4) + b"".join(U(p, 8) + rb(20) for p in sorted(random.randint(1, 2 ** 40) for _ in range(n)))
        n = random.randint(0, 3); body += U(n, 4) + b"".join(U(k, 8) + rb(16) for k in sorted(random.sample(range(2 ** 30), n)))
        n = random.randint(0, 2); body += U(n, 4) + rb(CK_BODY * n)
        return p12(body)
    if d == 0x13:
        if r(1): return ("vote", rb(48), r(64), rb(48), r(64), rb(48))
        n = random.randint(1, 8); return ("set", n) + tuple(rb(32) for _ in range(n))
    if d == 0x0D:
        f = [r(64)]; src = random.choice([0, 1, 2]); f.append(src)
        f += [r(64), rb(48)] if src == 0 else ([r(64)] if src == 1 else [r(64), r(64)])
        f.append(r(32)); mf = r(1); f.append(mf); f += [r(32)] if mf else []
        st = random.choice([0, 1, 2, 3, 4, 5, 6]); f.append(st)
        if st == 0:
            n = random.randint(0, 4); f += [r(64), r(64), r(128), r(128), r(64), r(32), n] + [(r(64), r(32), r(64), r(64), r(128), r(128), r(128)) for _ in range(n)]
        elif st == 1: f += [r(64), r(64)]
        elif st in (2, 3): f += [r(128), r(128)]
        elif st == 5: f += [r(8)]
        elif st == 6: f += [r(64), r(64), r(64), r(128), r(128)]
        bf = r(1); f.append(bf); f += [r(128) for _ in range(4)] if bf else []
        return tuple(f)
seen, total, rt = set(), 0, 0
for d, (parse, enc) in LAYOUT.items():
    for _ in range(25_000):
        f = rnd(d); body = enc(f); assert parse(body) == f; rt += 1
        inp = bytes([d]) + body; seen.add(inp); total += 1
def parses(p, b):
    try: p(b); return True
    except Bad: return False
shared = {}
for d in LAYOUT:
    hits = set()
    for _ in range(200):
        body = LAYOUT[d][1](rnd(d))
        for d2, (p2, _) in LAYOUT.items():
            if d2 != d and parses(p2, body): hits.add(hex(d2))
    shared[hex(d)] = sorted(hits)
print(f"random: {rt:,} round trips exact; {total:,} inputs, {len(seen):,} distinct (collisions of the encoding: {total - len(seen)})")
print("bodies that also parse under another engine layout (only the domain byte separates them):", {k: v for k, v in shared.items() if v})
json.dump({"code_vectors": ok, "journal_records": i, "random_inputs": total, "distinct": len(seen), "shared_layouts": shared},
          open(f"{A}/registry18.json", "w"), indent=1)
