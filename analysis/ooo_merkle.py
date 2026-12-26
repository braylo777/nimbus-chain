"""Proposition R' check: order-independent streaming Merkle hashing on k cores.
m = 4096 ops arrive in random order at uniform times over [0, A]; a node is hashed once all its leaves have
arrived; list scheduling on k cores, t_h = 0.231 us. Output: time from last arrival to root."""
import random, heapq, statistics, sys
m, th, A = 4096, 0.231e-3, 0.9          # ms
def run(k, rng):
    arr = sorted(rng.uniform(0, A) for _ in range(m)); rng.shuffle(arr)  # leaf i arrives at arr[i]
    # heap-indexed perfect tree: leaves at m..2m-1, node j has children 2j, 2j+1
    done = [0.0] * (2 * m); ready = [(arr[i], m + i) for i in range(m)]; heapq.heapify(ready)
    cores = [0.0] * k; kids = [0] * m
    while ready:
        r, j = heapq.heappop(ready)
        c = heapq.heappop(cores); t = max(r, c) + th; heapq.heappush(cores, t); done[j] = t
        if j > 1:
            p = j // 2; kids[p] += 1
            if kids[p] == 2: heapq.heappush(ready, (max(done[2*p], done[2*p+1]), p))
    return (done[1] - max(arr)) * 1000     # us
rng = random.Random(5)
print("ooo k  mean_us  p99_us  max_us   (bound (ceil log2 m)+1)*t_h = %.2f us; work/k = %s ms" %
      (13 * th * 1000, [round((2*m-1)*th/k, 3) for k in (1, 2, 4, 8)]))
for k in (1, 2, 3, 4, 8):
    xs = sorted(run(k, rng) for _ in range(300))
    print(f"ooo {k} {statistics.mean(xs):8.2f} {xs[int(.99*len(xs))]:8.2f} {xs[-1]:8.2f}")
