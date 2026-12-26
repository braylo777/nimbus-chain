import time, statistics, importlib, json
msg = b'nimbus-cert-test-message-32bytes!'
out = {}
for name, N in (("ml_dsa_44", 2000), ("ml_dsa_65", 2000), ("ml_dsa_87", 1000),
                ("slh_dsa_sha2_128f", 300), ("slh_dsa_sha2_128s", 300), ("slh_dsa_shake_128f", 300)):
    m = importlib.import_module("pqcrypto.sign." + name)
    pk, sk = m.keygen()
    t0 = time.perf_counter(); sig = m.sign(sk, msg); sign_ms = (time.perf_counter() - t0) * 1000
    xs = []
    for _ in range(N):
        t0 = time.perf_counter(); m.verify(pk, msg, sig); xs.append((time.perf_counter() - t0) * 1000)
    xs.sort()
    out[name] = dict(sig=len(sig), pk=len(pk), sign_ms=sign_ms, med=statistics.median(xs), mean=statistics.mean(xs), p99=xs[int(0.99*len(xs))])
    print(f"{name:>20}  sig {len(sig):>6} B  pk {len(pk):>5} B  sign {sign_ms:>8.3f} ms  verify median {out[name]['med']:.4f} mean {out[name]['mean']:.4f} p99 {out[name]['p99']:.4f} ms")
json.dump(out, open("pq_bench.json", "w"))
