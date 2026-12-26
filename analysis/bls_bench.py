"""
Real BLS12-381 aggregate-signature timing, using py_ecc (a pure-Python
REFERENCE implementation -- not production speed). Production libraries
(blst, mcl -- optimized C/assembly, used by Ethereum consensus clients)
are reported in public benchmarks at roughly 50-100x faster for pairing-
heavy operations. This establishes a real, honest upper bound and a
labeled order-of-magnitude estimate, not a production number -- no
production BLS binding is available in this environment.
"""
import time
from py_ecc.bls import G2ProofOfPossession as bls

msg = b'nimbus-cert-test-message-32bytes!'

print(f"{'n':>4}  {'sign (1 sig)':>14}  {'aggregate':>12}  {'fast-aggregate-verify':>22}")
for n in (21, 64):
    sks = list(range(1, n + 1))
    pks = [bls.SkToPk(sk) for sk in sks]

    t0 = time.perf_counter(); _ = bls.Sign(sks[0], msg); t1 = time.perf_counter()
    sign_ms = (t1 - t0) * 1000

    sigs = [bls.Sign(sk, msg) for sk in sks]
    t0 = time.perf_counter(); agg_sig = bls.Aggregate(sigs); t1 = time.perf_counter()
    agg_ms = (t1 - t0) * 1000

    t0 = time.perf_counter(); ok = bls.FastAggregateVerify(pks, msg, agg_sig); t1 = time.perf_counter()
    verify_ms = (t1 - t0) * 1000
    assert ok
    print(f"{n:>4}  {sign_ms:>11.1f} ms  {agg_ms:>9.1f} ms  {verify_ms:>19.1f} ms")

print("\nPublished production benchmarks (blst, not run in this environment):")
print("  single verify ~1-2 ms; pairing-dominated aggregate verify ~2-5 ms regardless of n")
print("  (aggregate verify cost is ~2 pairings + n point-multiplications, not n pairings)")
