"""Discrete-event model of P0: n validators, each a single-server queue (one thread). Leader L broadcasts the
proposal at t = 0 to all n (itself included) with lognormal one-way delay; each validator, in arrival order, verifies
the proposal then signs (t_v + t_s) and broadcasts a vote; each vote arriving at u costs one verification; u holds a
certificate at the completion of its q-th vote verification. Service times are sampled from this host's native data."""
import json, math, random, sys, statistics
V = json.load(open("ed25519_host2.json")); S = json.load(open("ed25519_sign_host2.json"))
def pct(x, p): x = sorted(x); return x[min(int(p*len(x)), len(x)-1)]
def run(n, ow, trials, rng, sig=0.3):
    q = math.ceil(0.8*n - 1e-9); out = []
    d = (lambda: ow*math.exp(sig*rng.gauss(0, 1))) if ow > 0 else (lambda: 0.0)
    for _ in range(trials):
        L = rng.randrange(n)
        prop_arr = [d() for _ in range(n)]
        # each validator u: first the proposal task, then vote tasks as they arrive (FIFO single server)
        vote_sent = []
        free = [0.0]*n
        for u in range(n):
            f = max(prop_arr[u], free[u]) + rng.choice(V) + rng.choice(S); free[u] = f; vote_sent.append(f)
        for u in range(n):
            arr = sorted(vote_sent[v] + d() for v in range(n))
            t = free[u]; done = 0
            for a in arr:
                t = max(t, a) + rng.choice(V); done += 1
                if done == q: out.append(t); break
    return out
rng = random.Random(3)
for n in (3, 4):
    for ow in (0, 0.1, 0.2, 0.3):
        x = run(n, ow, 20000, rng)
        print(f"model n={n} ow={ow} p50 {pct(x,.5)*1000:.0f} us p90 {pct(x,.9)*1000:.0f} us p99 {pct(x,.99)*1000:.0f} us")
