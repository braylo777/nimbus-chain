import os
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts4.py")).read().split("import numpy as np")[0])
ks = [1, 2, 4, 8, 16]
b0 = [0.1, 39.7, 61.9, 62.6, 62.6]; b4 = [0.1, 37.8, 41.6, 41.6, 41.6]
hk = [2, 4, 8, 16]
ino = [47.46, 3.00, 3.00, 3.00]; rnd = [204.34, 24.61, 3.56, 3.00]; rnd99 = [221.32, 31.17, 5.26, 3.01]
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.4, 2.4))
a1.plot(ks, b0, marker="o", ms=3.5, color=NAVY, lw=1.8, label="b = 0"); a1.plot(ks, b4, marker="o", ms=3.5, color=AMBER, lw=1.4, label="b = 4")
a1.set_xscale("log", base=2); a1.set_xticks(ks); a1.set_xticklabels(ks); a1.set_ylim(0, 70)
a1.set_xlabel("signature-verification cores"); a1.set_ylabel("max distance (km)"); a1.set_title("Budget saturates at k = 4"); a1.legend(loc="lower right")
a1.annotate("k = 1: infeasible\n(p99 1.30 ms at 0 km)", (1, 0.1), xytext=(30, 55), textcoords="offset points", fontsize=6.5, color=CRIT)
a2.plot(hk, ino, marker="o", ms=3.5, color=NAVY, lw=1.8, label="in-order arrival")
a2.plot(hk, rnd, marker="o", ms=3.5, color=AMBER, lw=1.4, label="random order (mean)")
a2.plot(hk, rnd99, ls="--", color=AMBER, lw=1.0, label="random order (p99)")
a2.axhline(3.0, color=TEAL, lw=0.9, ls=":"); a2.text(2.05, 3.5, "13·t_h = 3.0 µs (Prop. R)", fontsize=6.5, color=INK)
a2.set_xscale("log", base=2); a2.set_yscale("log"); a2.set_xticks(hk); a2.set_xticklabels(hk)
a2.set_xlabel("hashing cores"); a2.set_ylabel("root latency after last op (µs)"); a2.set_title("Merkle tail, m = 4,096"); a2.legend(fontsize=6.5)
save(fig, "f17_cores.png")
