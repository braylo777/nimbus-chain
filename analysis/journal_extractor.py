"""Lemma 9''' executed: journal-chain binding with SHA-384 truncated to k bits.
Journals of L = 4 records (random 141-byte order entries, real record layout len||seq||slot||entry) are chained as
c_i = H_k(0x0B || c_{i-1} || payload_i) from c_{-1} = H_k(0x0B || "genesis"). We draw journals until two distinct
ones share a head, compare the count with the birthday prediction sqrt(pi/2) * 2^(k/2), and run the proof's
extractor: walk back from the head; the first link whose inputs differ is an H_k collision u != v.
"""
import hashlib, json, math, random, sys
A = sys.argv[1] if len(sys.argv) > 1 else "."
random.seed(9)
L = 4
def Hk(k, b): return int.from_bytes(hashlib.sha384(b).digest(), "big") >> (384 - k)
def enc(k, v): return v.to_bytes((k + 7) // 8, "big")
def journal():
    return [len(e := bytes([0]) + random.randbytes(140)).to_bytes(2, "big") + i.to_bytes(8, "big") + (1).to_bytes(8, "big") + e
            for i in range(L)]
def chain(k, recs):
    c = Hk(k, b"\x0b" + b"genesis"); inputs = []
    for p in recs:
        u = b"\x0b" + enc(k, c) + p; inputs.append(u); c = Hk(k, u)
    return c, inputs
out = {}
for k in (16, 20, 24):
    counts, found = [], 0
    for run in range(200):
        seen, n = {}, 0
        while True:
            recs = journal(); n += 1
            head, inputs = chain(k, recs)
            if head in seen and seen[head][0] != recs:
                other = seen[head][1]
                for u, v in zip(reversed(inputs), reversed(other)):   # extractor: walk back from the head
                    if u != v:
                        assert Hk(k, u) == Hk(k, v); found += 1; break
                    # equal inputs imply equal predecessors: continue
                counts.append(n); break
            seen[head] = (recs, inputs)
    pred = math.sqrt(math.pi / 2) * 2 ** (k / 2)
    mean = sum(counts) / len(counts)
    out[k] = {"mean_journals": round(mean), "birthday_prediction": round(pred), "extracted": found, "runs": len(counts)}
    print(f"k = {k}: head collision after {mean:,.0f} journals on average (birthday {pred:,.0f}); extractor returned a genuine H_k collision in {found}/{len(counts)}")
json.dump(out, open(f"{A}/journal_extractor.json", "w"), indent=1)
