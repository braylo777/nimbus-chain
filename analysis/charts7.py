import os, glob, re, statistics
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts4.py")).read().split("import numpy as np")[0])
import numpy as np
d = {}
for f in glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ref_*.txt")):
    m = re.search(r"b=(\d) slot=([\d.]+) seed=\d diameter=([\d.]+)", open(f).read())
    d.setdefault((int(m[1]), float(m[2])), []).append(float(m[3]))
for k in sorted(d): print(k, round(statistics.mean(d[k]), 1))
slots = [0.0, 0.1, 0.25]; labs = ["certificate only\n(t_fin)", "end-to-end\nΔ_slot = 0.1 ms", "end-to-end\nΔ_slot = 0.25 ms"]
x = np.arange(3); w = 0.26
fig, ax = plt.subplots(figsize=(6.4, 2.5))
for i, (b, c) in enumerate(((0, NAVY), (2, TEAL), (4, AMBER))):
    v = [statistics.mean(d[(b, s)]) for s in slots]
    bars = ax.bar(x + (i-1)*w, v, w-0.03, color=c, label=f"b = {b} silent")
    for bb, vv in zip(bars, v): ax.text(bb.get_x()+bb.get_width()/2, vv+1.5, f"{vv:.0f}", ha="center", fontsize=7, color=INK)
ax.set_xticks(x); ax.set_xticklabels(labs); ax.set_ylabel("max metro diameter (km)"); ax.set_ylim(0, 115)
ax.set_title("Reference design: p99 ≤ 1 ms budget"); ax.legend(loc="upper right", ncol=3, fontsize=7)
save(fig, "f18_reference.png")
