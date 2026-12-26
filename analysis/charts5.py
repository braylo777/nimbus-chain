import glob, re, os
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts4.py")).read().split("import numpy as np")[0])
import numpy as np
d = {}
for f in glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "joint_*.txt")):
    m = re.search(r"b=(\d+) extra=([\d.]+) .* km=([\d.]+)", open(f).read()); d[(int(m[1]), float(m[2]))] = float(m[3])
ex = [0.0, 0.059, 0.118, 0.236]; bs = range(6)
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.4, 2.5), gridspec_kw={"width_ratios": [1.25, 1]})
cols = [BLUE_SOFT, TEAL, NAVY, AMBER]; labs = ["no hashing", "k=16", "k=8 (reference)", "k=4"]
for e, c, l in zip(ex, cols, labs):
    a1.plot(list(bs), [d[(b, e)] for b in bs], marker="o", ms=3.5, lw=1.8 if e == 0.118 else 1.2, color=c, label=l)
a1.axvline(4.5, color=CRIT, lw=0.8, ls="--"); a1.text(4.55, 58, "fast path\nlost", fontsize=6.5, color=CRIT)
a1.set_xlabel("withholding validators b (n = 21)"); a1.set_ylabel("max distance, p99 ≤ 1 ms (km)")
a1.set_title("Budget vs. withholders"); a1.legend(fontsize=6.5, loc="lower left"); a1.set_ylim(0, 68)
M = np.array([[d[(b, e)] for e in ex] for b in bs])
im = a2.imshow(M, cmap="Blues", aspect="auto", vmin=0, vmax=70)
for i in range(6):
    for j in range(4): a2.text(j, i, f"{M[i,j]:.0f}", ha="center", va="center", fontsize=7, color="white" if M[i,j] > 40 else INK)
a2.set_xticks(range(4)); a2.set_xticklabels(["0", ".059", ".118", ".236"]); a2.set_yticks(range(6))
a2.set_xlabel("Merkle critical-path cost (ms)"); a2.set_ylabel("b"); a2.set_title("Budget (km) by b × hashing"); a2.grid(False)
save(fig, "f16_joint.png")
