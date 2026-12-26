import os
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts4.py")).read().split("import numpy as np")[0])
ds = [0.25, 0.3, 0.35, 0.4, 0.5, 0.7]
o99 = [17.477, 4.347, 2.173, 1.717, 1.212, 1.338]; sp = [84.85, 51.61, 22.37, 9.80, 1.20, 0.02]
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.4, 2.45))
a1.plot(ds, o99, marker="o", ms=3.5, color=NAVY, lw=1.8, label="ordering p99")
a1.set_yscale("log"); a1.axhline(1.0, color=CRIT, lw=0.8, ls="--"); a1.text(0.255, 1.08, "1 ms", color=CRIT, fontsize=7)
a1.set_xlabel("skip deadline Δ_skip (ms)"); a1.set_ylabel("ordering p99 (ms)"); a1.set_title("Δ_skip trade-off (b = 4, 50 km)")
ax = a1.twinx(); ax.plot(ds, sp, color=AMBER, lw=1.2, ls="--", marker="s", ms=3); ax.set_ylabel("spurious skips (%)", color=AMBER)
ax.tick_params(axis="y", colors=AMBER); ax.grid(False); ax.spines["right"].set_visible(True)
D = [20, 30, 40, 50]; best = [0.926, 0.979, 1.060, 1.212]
a2.plot(D, best, marker="o", ms=3.5, color=BLUE_SOFT, lw=1.4, label="timeout fallback")
a2.plot([30, 40, 50], [0.977, 0.981, 1.081], marker="o", ms=3.5, color=NAVY, lw=1.8, label="slow-path fallback")
a2.legend(loc="upper left", fontsize=6.5)
a2.axhline(1.0, color=CRIT, lw=0.8, ls="--"); a2.axvspan(15, 42, color=TEAL, alpha=0.12)
a2.text(16.5, 0.87, "p99 ≤ 1 ms", color=TEAL, fontsize=7.5, fontweight="bold")
for x, y in zip([30, 40, 50], [0.977, 0.981, 1.081]): a2.text(x, y - 0.035, f"{y:.2f}", ha="center", fontsize=7, color=INK)
a2.set_xlim(15, 55); a2.set_ylim(0.85, 1.3)
a2.set_xlabel("metro diameter (km)"); a2.set_ylabel("best ordering p99 (ms)"); a2.set_title("Best ordering p99 (b = 4)")
fig.subplots_adjust(wspace=0.62)
save(fig, "f19_skip.png")
