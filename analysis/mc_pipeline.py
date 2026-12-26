"""Theorems A' and A'', small cases: every reachable state of pipelined voting under Rule V and Rule V+ (section 4.5).

This checks small cases only. It is not a proof.

Setting: n = 6 validators, f = 1 Byzantine, equal stake, 3 slots, certificate quorum q = 5 (4n/5 rounded up) or
q = 4 (2n/3). For n = 6 and f = 1, Theorem A'' needs 2q > n + 3f = 9. So q = 5 meets its condition and q = 4 does not.

Modelled:
- Every slot has a Byzantine leader. It sends two proposals. Each names any earlier proposal as its parent.
- In each slot, each honest validator abstains or votes for one proposal that its rule permits. All choices are explored.
- The Byzantine validator adds its vote to every proposal. So a proposal is certified if honest votes + f >= q.
- Every honest validator may know every certificate of an earlier slot. This covers each lag L >= 1, because a rule
  only permits more votes when more certificates are known, and abstaining is always allowed.
- Rule V+: every timeout certificate that could exist is kept: each set of n - f signers, with or without the
  Byzantine signer, and each false report it could make. A tie for the deepest proposal keeps each one.
- A state is the proposals and their parents, the certified set, the usable anchors, and the multiset of last votes
  (of vote histories in the timing modes). Honest validators are interchangeable, so their order is dropped.

Timing of the honest reports in Timeout(k) (Rule V+ only):
- "same":  all reports are taken at one slot boundary, after the votes of slot k. A validator uses the certificate
           only if its own last vote is in a slot <= k. The proof uses this order ("after every vote for a").
- "late":  a signer may report one slot early, and then still vote in slot k.
- "reuse": no signer votes in a slot <= k after it signs, but signers sign at different times. A validator uses the
           certificate after a vote in a slot > k too: the certificate can form late, and Rule V+ asks only for that.
- "both":  signers sign at different times, and both conditions hold: no vote in a slot <= k after Timeout(k), and
           clause (c) only for a validator whose last vote is in a slot <= k.

Not modelled:
- More than 3 slots, other n and f, unequal stake, more than two proposals in a slot, liveness.
- Votes out of slot order. An honest validator votes in increasing slot order. A report never holds a vote of the
  slot that is being voted on, or of a later slot.
- Broken signatures or hashes, and the slow path's child certificate.

The Rule V state count is the same for q = 5 and q = 4. That is not an error: at this size clause (b) reaches no
state that clause (a) does not reach.

A violation is two certified proposals where neither descends from the other. The search stops at the first one.
The state count of a stopped search is the number of states seen up to that point.

Use: python3 mc_pipeline.py DIR           writes DIR/mc_pipeline.json
     python3 mc_pipeline.py DIR --check   compares with DIR/mc_pipeline.json and writes nothing
"""

import json, sys, time
from functools import lru_cache
from itertools import combinations, combinations_with_replacement, product

N_VALIDATORS, F, SLOTS = 6, 1, 3
ALWAYS = SLOTS + 1


def ancestors(parent):
    """For each proposal, the set of its ancestors and itself. A parent always has a smaller number."""
    up = []
    for i, p in enumerate(parent):
        up.append({i} | (up[p] if p is not None else set()))
    return up


@lru_cache(maxsize=None)
def anchors(parent, reports, n, f, q):
    """Every anchor(T) of a timeout certificate T of n - f signers. reports: for each honest validator, its possible reports."""
    up, t, found = ancestors(parent), n - f, set()
    tau = t - f - (n - q)
    for byz in (0, f):
        honest = {
            tuple(sorted(r))
            for who in combinations(reports, t - byz)
            for r in product(*who)
        }
        for signed in honest:
            for lie in range(len(up)) if byz else (None,):
                support = {}
                for vote in signed + (lie,) * byz:
                    for x in up[vote]:
                        support[x] = support.get(x, 0) + 1
                enough = [x for x, c in support.items() if c >= tau]
                deepest = max(len(up[x]) for x in enough)
                found |= {x for x in enough if len(up[x]) == deepest}
    return frozenset(found)


def timeouts(parent, hist, k, timing, n, f, q):
    """Pairs (anchor, j): clause (c) may use the anchor if the validator's last vote is in a slot <= j. Before slot k."""
    out = set()
    for j in (k - 1,) if timing == "same" else range(1, k):
        first = {"same": -1, "late": j - 1, "reuse": j, "both": j}[
            timing
        ]  # hist[b] = last vote after slot b
        reports = tuple(tuple(sorted(set(h[first:]))) for h in hist)
        out |= {
            (x, ALWAYS if timing == "reuse" else j)
            for x in anchors(parent, reports, n, f, q)
        }
    return out


def explore(rule, q, timing="same", n=N_VALIDATORS, f=F, slots=SLOTS):
    assert (
        f == 1
    ), "with f > 1 the Byzantine signers could send different reports; this model gives them one"
    # Proposal 0 is the genesis: slot 0, certified, and the first "last vote" of each honest validator.
    front, total = {((None,), (0,), frozenset([0]), ((0,),) * (n - f), frozenset())}, 1
    for k in range(1, slots + 1):
        after = set()
        for parent, slot, cert, hist, anchor in front:
            if rule == "V+":
                anchor = (
                    anchor | timeouts(parent, hist, k, timing, n, f, q)
                    if k > 1
                    else anchor
                )
            size = len(parent)
            for pair in combinations_with_replacement(range(size), 2):
                options = []
                for h in hist:
                    v, ok = h[-1], [h[-1]]  # abstain
                    for new, p in ((size, pair[0]), (size + 1, pair[1])):
                        if (
                            p == v  # Rule V (a)
                            or (p in cert and slot[p] >= slot[v])  # Rule V (b)
                            or any(x == p and slot[v] <= j for x, j in anchor)
                        ):  # Rule V+ (c)
                            ok.append(new)
                    options.append([(h if timing != "same" else ()) + (x,) for x in ok])
                up = ancestors(parent + pair)
                for votes in {tuple(sorted(c)) for c in product(*options)}:
                    last = [h[-1] for h in votes]
                    certified = cert | {
                        i for i in (size, size + 1) if last.count(i) + f >= q
                    }
                    after.add((parent + pair, slot + (k, k), certified, votes, anchor))
                    for a, b in combinations(sorted(certified), 2):
                        if a not in up[b] and b not in up[a]:
                            return total + len(after), {
                                "slot": k,
                                "parents": parent + pair,
                                "slots": slot + (k, k),
                                "certified": sorted(certified),
                                "conflict": [a, b],
                                "honest_before": hist,
                                "honest_after": votes,
                                "anchors": sorted(anchor),
                            }
        front = after
        total += len(after)
    return total, None


def run():
    rows = []
    for rule, q, timing in (
        ("V", 5, "same"),
        ("V", 4, "same"),
        ("V+", 5, "same"),
        ("V+", 4, "same"),
        ("V+", 5, "late"),
        ("V+", 5, "reuse"),
        ("V+", 5, "both"),
    ):
        t0 = time.time()
        states, bad = explore(rule, q, timing)
        rows.append(
            {
                "rule": rule,
                "timing": timing,
                "n": N_VALIDATORS,
                "f": F,
                "q": q,
                "slots": SLOTS,
                "condition_2q_gt_n_plus_3f": 2 * q > N_VALIDATORS + 3 * F,
                "states": states,
                "violation": bad,
            }
        )
        print(
            f"Rule {rule}, q = {q}, timing {timing}: {states:,} states, "
            + (
                f"COUNTEREXAMPLE in slot {bad['slot']}: {bad}"
                if bad
                else "0 violations"
            )
            + f" ({time.time() - t0:.0f} s)",
            flush=True,
        )
    return json.loads(json.dumps(rows))


if __name__ == "__main__":
    path = (sys.argv[1] if len(sys.argv) > 1 else ".") + "/mc_pipeline.json"
    rows = run()
    if "--check" in sys.argv:
        same = json.load(open(path)) == rows
        print("check: " + ("same as" if same else "DIFFERENT from") + " the saved JSON")
        sys.exit(0 if same else 1)
    json.dump(rows, open(path, "w"), indent=1)
