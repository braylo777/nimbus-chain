"""Most Byzantine faults f that n validators permit when a fast path decides in two message delays with up to p faults.

Kuznetsov, Tonkikh and Zhang (arXiv:2102.12825, Theorem 4.5) prove the lower bound n >= max(3f + 2p - 1, 3f + 1) for
partially synchronous consensus in which the proposers are also acceptors, with 1 <= p <= f. They write t for p.
They do not write about NIMBUS. To set p = n - q, with q = ceil(4n/5) the fast quorum, is our reading.
    python3 analysis/fast_bound.py           # prints: n=21 p=4 max_f=4
    python3 analysis/fast_bound.py --check   # tests the numbers that the whitepaper uses (O23, Proposition U)
"""
import sys


def needed(f, p):
    """Fewest validators that the lower bound permits."""
    return max(3 * f + 2 * p - 1, 3 * f + 1)


def max_f(n, p):
    """Largest f that the bound permits, or None when the bound does not apply (p > f)."""
    f = max((f for f in range(1, n) if needed(f, p) <= n), default=None)
    return f if f is not None and f >= p else None


def certificate_safe(n, q, f):
    """Theorem A'' condition for recovery by timeout certificates."""
    return 2 * q > n + 3 * f


def check():
    n, fast, slow = 21, -(-4 * 21 // 5), -(-2 * 21 // 3)
    assert (fast, slow, n - fast) == (17, 14, 4)
    assert needed(4, 4) == 19 <= n < needed(5, 4) == 22 and max_f(n, 4) == 4
    assert [max_f(n, p) for p in (1, 2, 3, 4, 5)] == [6, 6, 5, 4, None]      # f >= 5 needs a smaller p
    assert all(needed(f, f) == max(5 * f - 1, 3 * f + 1) for f in range(1, 50))  # the paper's 5f - 1 case
    assert max(11, 10) < slow and 11 + 10 == n                                # an 11/10 split has no 2/3 side
    assert certificate_safe(n, fast, 4) and not certificate_safe(n, fast, 5)  # f < n/5
    assert certificate_safe(n, slow, 2) and not certificate_safe(n, slow, 3)  # f < n/9
    f, t = 4, n - 4                                                           # scope remark after Proposition U
    honest_for = slow - f                                                     # honest votes in a 2/3 certificate, least
    in_tc = (t - f) - ((n - f) - honest_for)                                  # of these, least in a timeout certificate
    assert (honest_for, in_tc, t - f - (n - fast)) == (10, 6, 9)
    print("fast_bound: all checks pass")


if __name__ == "__main__":
    print(f"n=21 p=4 max_f={max_f(21, 4)}")
    if "--check" in sys.argv[1:]:
        check()
