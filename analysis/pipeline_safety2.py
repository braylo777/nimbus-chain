"""Rules x adversary strategies for pipelined chaining (see pipeline_safety.py for the model)."""
import random, statistics
N, BYZ, Q, SLOTS, LAG = 21, 6, 14, 60, 2
HON = list(range(N - BYZ))

def run(rule, strat, rng):
    parent = {0: None}; slot_of = {0: 0}; nid = [1]
    certified = {0}; cert_slot = {0: -10**9}
    last = {v: 0 for v in HON}
    losers = []  # uncertified proposals that received honest votes
    def new(k, par):
        i = nid[0]; nid[0] += 1; parent[i] = par; slot_of[i] = k; return i
    def anc(a, b):
        while b is not None:
            if b == a: return True
            b = parent[b]
        return False
    for k in range(1, SLOTS + 1):
        kn = [p for p in certified if cert_slot[p] <= k - LAG]
        hq = max(kn, key=lambda p: slot_of[p])
        leader = rng.randrange(N)
        byz_votes = {}
        if leader >= N - BYZ:
            common = max(set(last.values()), key=lambda x: sum(1 for v in HON if last[v] == x))
            recent = [L for L in losers if slot_of[L] >= k - LAG - 1 and L not in certified]
            if strat == "fork" and recent:
                props = [new(k, recent[-1])]; byz_votes = {props[0]: BYZ}
            elif strat == "fork":
                props = [new(k, common), new(k, common)]; byz_votes = {props[0]: 0, props[1]: BYZ}
            elif strat == "splitwithhold":
                props = [new(k, common), new(k, common)]; byz_votes = {p: 0 for p in props}
            else:  # equivocate
                props = [new(k, common), new(k, rng.choice(list(parent.keys())))]; byz_votes = {p: BYZ for p in props}
        else:
            lv = last.get(leader, hq)
            par = hq if (rule == "unlock" and slot_of[hq] >= slot_of[lv]) else lv
            props = [new(k, par)]
            byz_votes = {props[0]: 0 if strat == "splitwithhold" else BYZ}
        votes = dict(byz_votes)
        half = set(rng.sample(HON, len(HON) // 2))
        for v in HON:
            order = props if (v in half or len(props) == 1) else props[::-1]
            for p in order:
                par = parent[p]
                if rule == "none": ok = True
                elif rule == "qclock": ok = anc(hq, par)             # extends highest KNOWN certificate
                else:
                    ok = par == last[v] or (rule == "unlock" and par in kn and slot_of[par] >= slot_of[last[v]])
                if ok:
                    votes[p] += 1; last[v] = p; break
        for p in props:
            if votes[p] >= Q: certified.add(p); cert_slot[p] = k
            elif votes[p] > byz_votes.get(p, 0): losers.append(p)
    certs = sorted(certified, key=lambda p: slot_of[p])
    viol = any(not anc(a, b) for a, b in zip(certs, certs[1:]))
    cs = {slot_of[p] for p in certified if p != 0}
    return viol, len(cs) / SLOTS, all(s not in cs for s in range(SLOTS - 9, SLOTS + 1))

rng = random.Random(29); T = 1500
print(f"{'rule':>9} {'adversary':>14} {'violations':>12} {'certified slots':>16} {'stalled runs':>13}")
for rule in ("none", "qclock", "lastvote", "unlock"):
    for strat in ("equivocate", "fork", "splitwithhold"):
        res = [run(rule, strat, rng) for _ in range(T)]
        print(f"{rule:>9} {strat:>14} {sum(r[0] for r in res):>6}/{T:<5} {statistics.mean(r[1] for r in res)*100:>15.1f}% "
              f"{sum(r[2] for r in res):>6}/{T}")
