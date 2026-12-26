"""
Model M3: pipelined chaining with Rule V+ (vote lock + timeout-certificate unlock).

Timeout certificate T for slot k: formed L slots later if slot k has no announced certificate; t = n - f
signers, each reporting its current last vote. Adversary picks T's composition (f Byzantine signers with
adversarial reports + the t - f honest signers least supportive of any hidden certificate).
anchor(T) = deepest proposal x with |{signers whose reported vote descends from x}| >= tau,
tau = t - f - (n - q). Rule V+: vote for pi at slot k iff unvoted at k and parent(pi) is
  (a) own last vote, (b) a known certified proposal at slot >= slot(last vote), or
  (c) anchor(T) for a known T of slot k' >= slot(last vote).
All reports in T are taken at one slot boundary. Mixed report times are not modelled: see mc_pipeline.py.
Modes (the `recovery` argument):
  False      Rule V, no timeout certificates
  "draft"    clause (c) without condition (ii): the rule in the paper before 2026-12-26
  "V+"       Rule V+ with conditions (i) and (ii): clause (c) only if slot(last vote) <= k'. Honest votes go in slot order
             and a report for slot k' is made in slot k' + L, so condition (i) holds.
  "V+pause"  the same rule and the pause of Proposition N: after a timeout, no honest vote until the last slot with
             honest votes, m, has a timeout certificate or a known certificate. A slot that a pause skips starts no pause.
Claim (Theorem A''): if 2q > n + 3f, certified proposals are totally ordered. "V+" alone can stop: see the table.
Column "tail": 10 more slots with honest leaders only (the Byzantine validators do not vote). It counts the runs with no certificate in them.
"""
import random, statistics, sys
from multiprocessing import Pool

def run(n, f, q, strat, recovery, rng, SLOTS=60, L=2, TAIL=10):
    H = list(range(n - f)); t = n - f; tau = t - f - (n - q)
    parent = {0: None}; slot_of = {0: 0}; nid = [1]
    certified = {0}; announced = {0: -10**9}
    last = {v: 0 for v in H}
    tcs = {}          # slot -> anchor, known from slot k+L on
    pause_m, resumed = None, 0   # the slot a pause waits for; the first slot after the last pause
    hidden_sib = {}   # certified hidden proposal -> its uncertified sibling
    def new(k, par):
        i = nid[0]; nid[0] += 1; parent[i] = par; slot_of[i] = k; return i
    def anc(a, b):
        while b is not None:
            if b == a: return True
            b = parent[b]
        return False
    def anchor_of(reports):
        cnt = {}
        for r in reports:
            while r is not None:
                cnt[r] = cnt.get(r, 0) + 1; r = parent[r]
        ok = [x for x, c in cnt.items() if c >= tau]
        return max(ok, key=lambda x: slot_of[x])
    for k in range(1, SLOTS + TAIL + 1):
        if k == SLOTS + 1: strat = "splitwithhold"   # in the tail: no Byzantine votes, and no Byzantine leaders
        ks = k - L
        if ks >= 1 and ks not in tcs and not any(slot_of[p] == ks for p in announced):
            # timeout certificate for slot ks, adversarial composition
            hid = [h for h in hidden_sib if slot_of[h] <= ks]
            def supports_hidden(v): return any(anc(h, last[v]) for h in hid)
            hon = sorted(H, key=supports_hidden)[: t - f]
            byz_report = hidden_sib[hid[-1]] if hid else rng.choice(list(parent))
            tcs[ks] = (anchor_of([last[v] for v in hon] + [byz_report] * f), k)  # (anchor, formation slot)
            if recovery == "V+pause" and pause_m is None and ks >= resumed: pause_m = k - 1
        if pause_m is not None:
            if pause_m not in tcs and not any(slot_of[p] == pause_m and s <= k - L for p, s in announced.items()): continue
            pause_m, resumed = None, k
        kn = [p for p, s in announced.items() if s <= k - L]
        ktc = {s: a for s, a in tcs.items()}
        def usable(s, formed, lv): return slot_of[lv] <= s if recovery in ("V+", "V+pause") else formed > slot_of[lv]
        def justified(v):
            lv = last[v]
            c = [lv] + [p for p in kn if slot_of[p] >= slot_of[lv]]
            if recovery: c += [a for s, (a, formed) in ktc.items() if usable(s, formed, lv)]
            return c
        def leader_parent(v):
            lv = last[v]
            after = [(formed, a) for s, (a, formed) in ktc.items() if usable(s, formed, lv)] if recovery else []
            base = max(after)[1] if after else lv
            newer = [p for p in kn if slot_of[p] > slot_of[base] and slot_of[p] >= slot_of[lv]]
            return max(newer, key=lambda p: slot_of[p]) if newer else base
        leader = rng.randrange(n if k <= SLOTS else n - f)
        common = max(set(last.values()), key=lambda x: sum(1 for v in H if last[v] == x))
        byzv = {}; hide = False
        if leader >= n - f:
            if strat in ("hiddencert", "splitwithhold"):
                props = [new(k, common), new(k, common)]
                byzv = {props[0]: 0, props[1]: f if strat == "hiddencert" else 0}; hide = strat == "hiddencert"
            elif strat == "fork":
                losers = [p for p in parent if p not in certified and slot_of[p] >= k - L - 1 and p != 0]
                props = [new(k, losers[-1])] if losers else [new(k, common), new(k, common)]
                byzv = {p: f for p in props}
            else:
                props = [new(k, common), new(k, rng.choice(list(parent)))]; byzv = {p: f for p in props}
        else:
            par = leader_parent(leader)
            props = [new(k, par)]; byzv = {props[0]: 0 if strat == "splitwithhold" else f}
        votes = dict(byzv)
        half = set(rng.sample(H, len(H) // 2))
        for v in H:
            J = set(justified(v))
            for p in (props if (v in half or len(props) == 1) else props[::-1]):
                if parent[p] in J:
                    votes[p] += 1; last[v] = p; break
        for p in props:
            if votes[p] >= q:
                certified.add(p)
                if hide and len(props) == 2:
                    hidden_sib[p] = props[0] if p == props[1] else props[1]
                else:
                    announced[p] = k
    certs = sorted(certified, key=lambda p: slot_of[p])
    viol = any(not anc(a, b) for a, b in zip(certs, certs[1:]))
    cs = {slot_of[p] for p in certified if p != 0}
    return (viol, sum(s <= SLOTS for s in cs) / SLOTS, all(s not in cs for s in range(SLOTS - 9, SLOTS + 1)),
            all(s <= SLOTS for s in cs))

MODES = (False, "draft", "V+", "V+pause")
CONFIGS = ((21, 4, 17, "n=21 f=4 q=17 (2q>n+3f)"), (21, 6, 14, "n=21 f=6 q=14 (2q≤n+3f)"))

def row(job):
    (n, f, q, name), mode, strat, T = job
    rng = random.Random(f"31 {n} {f} {mode} {strat}")   # one seed per row, so the rows can run at the same time
    res = [run(n, f, q, strat, mode, rng) for _ in range(T)]
    viol, stalled, tail = (sum(x[i] for x in res) for i in (0, 2, 3))
    return (f"{name:>30} {mode or 'V':>8} {strat:>14} {viol:>5}/{T:<5} {statistics.mean(x[1] for x in res)*100:>9.1f}% "
            f"{stalled:>4}/{T:<4} {tail:>4}/{T}")

if __name__ == "__main__":
    T = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    print(f"{'config':>30} {'rule':>8} {'adversary':>14} {'violations':>11} {'certified':>10} {'stalled':>9} {'tail':>8}")
    jobs = [(c, m, a, T) for c in CONFIGS for m in MODES for a in ("equivocate", "fork", "splitwithhold", "hiddencert")]
    with Pool(8) as pool:
        for line in pool.imap(row, jobs): print(line, flush=True)
