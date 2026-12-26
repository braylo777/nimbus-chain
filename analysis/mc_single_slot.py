"""Theorem B, small cases: every vote pattern in one slot, n = 3-8 validators, equal stake, every f < n/3.

This checks small cases only. It is not a proof.

Quorums are the paper's (section 3.2): slow s(Q) >= 2/3, fast s(Q) >= 4/5. Stakes are exact fractions.
Modelled: two proposals A and B with distinct roots. Each honest validator is offline, votes A, or votes B.
Each Byzantine validator votes for both. This is the worst case, because more votes only make more certificates.
Each vote counts for the fast and for the slow certificate.
Not modelled: unequal stake, more than two proposals, the slow path's child certificate, broken signatures or hashes.
A violation is a slot in which A and B both have a certificate, of any kind.
The strict slow rule s(Q) > 2/3 is counted too. It can only form fewer certificates.

Use: python3 mc_single_slot.py DIR           writes DIR/mc_single_slot.json
     python3 mc_single_slot.py DIR --check   compares with DIR/mc_single_slot.json and writes nothing
"""

import json, sys
from fractions import Fraction
from itertools import product

FAST, SLOW, THIRD = Fraction(4, 5), Fraction(2, 3), Fraction(1, 3)


def run():
    r = {
        "cases": 0,
        "violations": 0,
        "violations_strict_slow": 0,
        "fast_certificate_below_4_5_live_honest": 0,
        "first_fast_below_4_5": None,
        "by_n": {},
    }
    for n in range(3, 9):
        before = r["cases"]
        for f in (f for f in range(n) if Fraction(f, n) < THIRD):
            for votes in product("-AB", repeat=n - f):
                r["cases"] += 1
                stake = [Fraction(votes.count(p) + f, n) for p in "AB"]
                live = Fraction(n - f - votes.count("-"), n)
                r["violations"] += all(s >= SLOW or s >= FAST for s in stake)
                r["violations_strict_slow"] += all(s > SLOW or s >= FAST for s in stake)
                if max(stake) >= FAST and live < FAST:
                    r["fast_certificate_below_4_5_live_honest"] += 1
                    r["first_fast_below_4_5"] = r["first_fast_below_4_5"] or {
                        "n": n,
                        "f": f,
                        "honest_votes": "".join(votes),
                        "live_honest_stake": str(live),
                        "fast_stake": str(max(stake)),
                    }
        r["by_n"][str(n)] = r["cases"] - before
    return r


if __name__ == "__main__":
    path = (sys.argv[1] if len(sys.argv) > 1 else ".") + "/mc_single_slot.json"
    out = run()
    print(
        f"{out['cases']:,} cases, {out['violations']} violations (strict slow rule: {out['violations_strict_slow']})"
    )
    print(
        f"fast certificate below 4/5 live-honest stake: {out['fast_certificate_below_4_5_live_honest']:,} cases; first: {out['first_fast_below_4_5']}"
    )
    if "--check" in sys.argv:
        same = json.load(open(path)) == out
        print("check: " + ("same as" if same else "DIFFERENT from") + " the saved JSON")
        sys.exit(0 if same else 1)
    json.dump(out, open(path, "w"), indent=1)
    sys.exit(1 if out["violations"] else 0)
