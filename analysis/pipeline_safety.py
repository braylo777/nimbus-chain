"""
Theorem A' fuzz test: safety of pipelined (optimistic-parent) chaining.

n=21 equal stake, 6 Byzantine (f<1/3), certificate threshold q=14 (=ceil(2n/3)).
Leaders are uniform-random per slot (VRF). Byzantine leaders equivocate: two proposals with
different parents, delivered first to disjoint halves of the honest set (adversarial scheduling).
Byzantine validators vote for every proposal. Honest validators vote at most once per slot, for the
first delivered proposal that satisfies the voting rule. Certificates become known with a lag of
L slots (a slot-k voter knows certificates of slots <= k-L).

Rules compared:
  none     : vote for the first delivered proposal, any parent (ablation)
  lastvote : parent(pi) must equal the validator's last vote
  unlock   : parent(pi) = last vote, OR parent is a KNOWN certified proposal at slot >= slot(last vote)
Honest leaders extend the highest of {own last vote, highest known certified proposal}.

Safety violation: two certified proposals a, b with slot(a) <= slot(b), b not a descendant of a.
Liveness: fraction of slots whose (some) proposal is certified; stall = no certificate in last 10 slots.
"""
import random, sys, statistics

N, BYZ, Q, SLOTS, LAG = 21, 6, 14, 60, 2
HON = list(range(N - BYZ))

def run(rule, rng, byz_leaders=True):
    parent = {0: None}; slot_of = {0: 0}; nid = [1]
    certified = {0}; cert_slot = {0: -10**9}
    last = {v: 0 for v in HON}
    def new(k, par):
        i = nid[0]; nid[0] += 1; parent[i] = par; slot_of[i] = k; return i
    def ancestor(a, b):
        while b is not None:
            if b == a: return True
            b = parent[b]
        return False
    def known(k):
        return [p for p in certified if cert_slot[p] <= k - LAG]
    for k in range(1, SLOTS + 1):
        leader = rng.randrange(N)
        kn = known(k)
        if leader >= N - BYZ and byz_leaders:
            cands = list(parent.keys())
            locks = sorted(set(last.values()), key=lambda x: -sum(1 for v in HON if last[v] == x))
            p1 = locks[0]
            p2 = rng.choice([c for c in cands if c != p1]) if len(cands) > 1 else p1
            props = [new(k, p1), new(k, p2)]
        else:
            lv = last[leader] if leader in last else max(kn, key=lambda p: slot_of[p])
            hq = max(kn, key=lambda p: slot_of[p])
            par = hq if slot_of[hq] >= slot_of[lv] else lv
            props = [new(k, par)]
        votes = {p: BYZ for p in props}  # Byzantine vote for everything
        half = set(rng.sample(HON, len(HON) // 2))
        for v in HON:
            order = props if (v in half or len(props) == 1) else props[::-1]
            for p in order:
                par = parent[p]
                ok = (rule == "none" or par == last[v] or
                      (rule == "unlock" and par in kn and slot_of[par] >= slot_of[last[v]]))
                if ok:
                    votes[p] += 1; last[v] = p; break
        for p in props:
            if votes[p] >= Q:
                certified.add(p); cert_slot[p] = k
    certs = sorted(certified, key=lambda p: slot_of[p])
    viol = any(not ancestor(a, b) for a, b in zip(certs, certs[1:]))
    cert_slots = {slot_of[p] for p in certified if p != 0}
    live = len(cert_slots) / SLOTS
    stall = all(s not in cert_slots for s in range(SLOTS - 9, SLOTS + 1))
    return viol, live, stall

rng = random.Random(23)
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
print(f"{'rule':>9}  {'runs with safety violation':>27}  {'certified-slot fraction':>24}  {'stalled (last 10 slots empty)':>30}")
for rule in ("none", "lastvote", "unlock"):
    res = [run(rule, rng) for _ in range(TRIALS)]
    v = sum(r[0] for r in res); lv = statistics.mean(r[1] for r in res); st = sum(r[2] for r in res)
    print(f"{rule:>9}  {v:>20}/{TRIALS:<6}  {lv*100:>23.1f}%  {st:>23}/{TRIALS:<6}")
res = [run("unlock", rng, byz_leaders=False) for _ in range(500)]
print(f"unlock, honest leaders only: violations {sum(r[0] for r in res)}/500, certified-slot fraction "
      f"{statistics.mean(r[1] for r in res)*100:.1f}%")
