"""State-root cost: binary Merkle trie over N = 2^D account slots (compact: depth D). A batch touching m uniform
keys must rehash every node on the union of their root paths. E[#nodes] = sum_{d=0}^{D} 2^d (1 - (1 - 2^-d)^m).
Checked by direct simulation; converted to time with measured SHA-384 t_h = 0.398 us."""
import random, math
def expected(D, m): return sum((2**d) * (1 - (1 - 2.0**-d)**m) for d in range(D + 1))
def simulate(D, m, rng):
    keys = [rng.getrandbits(D) for _ in range(m)]
    return sum(len({k >> (D - d) for k in keys}) for d in range(D + 1))
rng = random.Random(12); th = 0.398e-3
print("smt D m expected simulated hashes/op  time_1core_ms  cores_for_0.25ms_slot  cores_for_1ms")
for D in (20, 24, 30):
    for m in (1366, 4096):
        e = expected(D, m); s = sum(simulate(D, m, rng) for _ in range(5)) / 5
        t1 = e * th
        print(f"smt {D} {m} {e:9.0f} {s:9.0f} {e/m:6.2f} {t1:8.2f} {math.ceil(t1/0.25):4d} {math.ceil(t1/1.0):4d}")
