import math, random, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

OUT = os.path.join(os.path.dirname(__file__), "..", "figs")
os.makedirs(OUT, exist_ok=True)

NAVY, AMBER, TEAL, PURPLE = "#265397", "#D9822B", "#2A9D8F", "#8E5BB8"
INK, INK_SOFT, GRID, BLUE_SOFT = "#16213E", "#4A5578", "#E3E7EF", "#A9C4EA"
CRIT = "#C0392B"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 8.5, "axes.titlesize": 9.5, "axes.titleweight": "bold",
    "axes.titlelocation": "left", "axes.titlecolor": INK, "axes.labelcolor": INK_SOFT, "axes.edgecolor": GRID,
    "xtick.color": INK_SOFT, "ytick.color": INK_SOFT, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.7,
    "axes.spines.top": False, "axes.spines.right": False, "axes.axisbelow": True, "figure.dpi": 220,
    "savefig.bbox": "tight", "savefig.pad_inches": 0.06, "legend.frameon": False, "legend.fontsize": 8,
})

def save(fig, name):
    fig.savefig(os.path.join(OUT, name), facecolor="white"); plt.close(fig)

def label_end(ax, x, y, text, color_line, dx=6, dy=0, ha="left"):
    ax.annotate(text, (x, y), xytext=(dx, dy), textcoords="offset points", color=INK, fontsize=8,
                va="center", ha=ha, fontweight="bold")

rng = random.Random(7)

# ---- F1: finality distribution (network model, §6.1 regime) ---------------------------
def fast_slow(n, med, sig):
    mu = math.log(med)
    def q(frac):
        r = sorted(rng.lognormvariate(mu, sig) + rng.lognormvariate(mu, sig) for _ in range(n))
        return r[math.ceil(frac * n) - 1]
    f = 0.46 + q(0.8); s = 0.46 + q(2/3) + q(2/3)
    return min(f, s)
xs = sorted(fast_slow(21, 18.0, 0.5) for _ in range(20000))
p50, p99 = xs[len(xs)//2], xs[int(0.99*len(xs))]
fig, ax = plt.subplots(figsize=(6.4, 2.5))
ax.hist(xs, bins=70, color=NAVY, edgecolor="white", linewidth=0.4)
for v, lab in ((p50, f"p50 {p50:.1f} ms"), (p99, f"p99 {p99:.1f} ms")):
    ax.axvline(v, color=INK, lw=1, ls=(0, (3, 2)))
    ax.text(v, ax.get_ylim()[1]*0.93, " " + lab, color=INK, fontsize=8, fontweight="bold")
ax.axvspan(60, 100, color=BLUE_SOFT, alpha=0.25, lw=0)
ax.text(80, ax.get_ylim()[1]*0.62, "§6.2 closed-form\nfast-path band", ha="center", color=INK_SOFT, fontsize=7.5)
ax.set_xlabel("finality (ms)"); ax.set_ylabel("slots")
ax.set_title("Simulated finality distribution — n=21, one-way median 18 ms, σ=0.5, 20,000 slots")
save(fig, "f1_finality_hist.png")

# ---- F2: jitter sensitivity -----------------------------------------------------------
sig = [0.2, 0.5, 0.9, 1.3]; p50s = [41.0, 51.0, 72.3, 104.9]; p99s = [45.5, 66.1, 111.5, 175.6]; fw = [100, 100, 95.4, 78.5]
fig, ax = plt.subplots(figsize=(6.4, 2.5))
ax.plot(sig, p99s, color=AMBER, lw=2, marker="o", ms=5, mec="white", mew=1.2)
ax.plot(sig, p50s, color=NAVY, lw=2, marker="o", ms=5, mec="white", mew=1.2)
label_end(ax, sig[-1], p99s[-1], "p99", AMBER); label_end(ax, sig[-1], p50s[-1], "p50", NAVY)
for s_, v, w in zip(sig, p99s, fw):
    if w < 100: ax.annotate(f"fast path wins {w:.1f}%", (s_, v), xytext=(-8, 8), textcoords="offset points", ha="right", fontsize=7.5, color=INK_SOFT)
ax.set_xlim(0.1, 1.6); ax.set_ylim(30, 195); ax.set_xlabel("network jitter σ (log-space)"); ax.set_ylabel("finality (ms)")
ax.set_title("Jitter, not median latency, drives the tail — n=21, one-way median fixed at 18 ms")
save(fig, "f2_jitter.png")

# ---- F3: liveness cliff ---------------------------------------------------------------
live = [100, 90, 85, 80, 75, 70, 67, 60, 50]; mean = [51.3, 57.8, 63.4, 74.6, 110.8, 122.0, 145.3, None, None]
fig, ax = plt.subplots(figsize=(6.4, 2.6))
xpos = range(len(live))
cols = [NAVY if l >= 80 else (AMBER if l >= 67 else GRID) for l in live]
for x, m, c, l in zip(xpos, mean, cols, live):
    if m is None:
        ax.bar(x, 160, color="white", edgecolor=CRIT, hatch="////", linewidth=0.8, width=0.72)
        ax.text(x, 80, "STALL", rotation=90, ha="center", va="center", color=CRIT, fontsize=8, fontweight="bold")
    else:
        ax.bar(x, m, color=c, width=0.72)
        ax.text(x, m + 3, f"{m:.0f}", ha="center", fontsize=7.5, color=INK)
ax.set_xticks(list(xpos)); ax.set_xticklabels([f"{l}%" for l in live])
ax.axvline(3.5, color=INK, lw=0.9, ls=(0, (3, 2))); ax.axvline(6.5, color=INK, lw=0.9, ls=(0, (3, 2)))
ax.text(1.5, 176, "fast path (≥4/5)", ha="center", color=NAVY, fontweight="bold", fontsize=8)
ax.text(5.0, 176, "slow path only", ha="center", color="#8A4F12", fontweight="bold", fontsize=8)
ax.text(7.5, 176, "no quorum (<2/3)", ha="center", color=CRIT, fontweight="bold", fontsize=8)
ax.set_ylim(0, 190); ax.set_xlabel("live (responsive) stake"); ax.set_ylabel("mean finality (ms)")
ax.set_title("Liveness is a cliff, not a slope — thresholds land exactly at Theorem B's 4/5 and Lemma 5's 2/3")
save(fig, "f3_liveness.png")

# ---- F4: patience threshold ---------------------------------------------------------
p = 0.9
k = [x/10 for x in range(10, 601)]
fig, ax = plt.subplots(figsize=(6.4, 2.5))
ax.plot(k, [1 - p/x for x in k], color=NAVY, lw=2)
ks = [2, 5, 10, 50]; ds = [0.55, 0.82, 0.91, 0.982]
ax.scatter(ks, ds, s=38, color=AMBER, edgecolor="white", linewidth=1.2, zorder=3)
for x, d in zip(ks, ds):
    ax.annotate(f"δ*={d}", (x, d), xytext=(6, -11), textcoords="offset points", fontsize=7.5, color=INK)
ax.fill_between(k, [1 - p/x for x in k], 1.02, color=BLUE_SOFT, alpha=0.25, lw=0)
ax.text(35, 0.62, "cooperation sustainable\n(δ ≥ δ*)", color=NAVY, fontsize=8, fontweight="bold", ha="center")
ax.text(35, 0.99, "", fontsize=1)
ax.set_xscale("log"); ax.set_ylim(0, 1.02); ax.set_xlim(1, 60)
ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}×R"))
ax.set_xlabel("one-shot deviation gain G (multiples of per-slot reward R), S=0"); ax.set_ylabel("critical discount δ*")
ax.set_title("Corollary 25C — δ* = 1 − Rp/G (line) with Monte Carlo sign-flip points (dots)")
save(fig, "f4_patience.png")

# ---- F5: censorship delay ----------------------------------------------------------
fig, ax = plt.subplots(figsize=(6.4, 2.5))
K = list(range(0, 9))
for f, c, lab in ((0.10, TEAL, "f = 0.10"), (0.20, NAVY, "f = 0.20"), (1/3, AMBER, "f → 1/3")):
    ys = [f**kk for kk in K]
    ax.plot([kk*32 for kk in K], ys, color=c, lw=2, marker="o", ms=4, mec="white", mew=1, label=lab)

ax.axhline(0.01, color=INK, lw=0.9, ls=(0, (3, 2))); ax.text(205, 0.013, "p99 crossing: 64 / 96 / 160 ms", fontsize=7.5, color=INK, fontweight="bold")
ax.set_yscale("log"); ax.set_xlim(0, 300); ax.set_ylim(1e-4, 1.3); ax.legend(loc="upper right")
ax.set_xlabel("inclusion delay (ms, 32 ms slots)"); ax.set_ylabel("P(delay > t)")
ax.set_title("Proposition 14′ — censorship delay is geometric, P(D>k)=fᵏ; p99 = 160 ms at f→1/3")
save(fig, "f5_censorship.png")

# ---- F6: crypto benchmarks (log) ----------------------------------------------------
labels = ["BLS12-381 aggregate-verify\npy_ecc (pure Python)", "BLS12-381 aggregate-verify\nblst (production C)",
          "Ed25519 single verify\nlibsodium (production C)"]
vals = [664, 1.40, 0.066]
fig, ax = plt.subplots(figsize=(6.4, 2.1))
bars = ax.barh(labels[::-1], vals[::-1], color=[TEAL, NAVY, GRID][::-1] if False else [TEAL, NAVY, BLUE_SOFT], height=0.55)
for b, v in zip(bars, vals[::-1]):
    ax.text(v*1.25, b.get_y()+b.get_height()/2, f"{v:g} ms", va="center", fontsize=8, fontweight="bold", color=INK)
ax.axvline(1.0, color=CRIT, lw=1.1, ls=(0, (3, 2))); ax.text(1.08, -0.45, "1 ms budget", color=CRIT, fontsize=7.5, fontweight="bold")
ax.set_xscale("log"); ax.set_xlim(0.03, 4000); ax.set_xlabel("time per call (ms, log scale), n=21")
ax.grid(axis="y", visible=False)
ax.set_title("Signature verification — production BLS alone exceeds the whole 1 ms budget")
save(fig, "f6_crypto.png")

# ---- F7: integrated architectures ---------------------------------------------------
arch = ["BLS aggregate · 10 GbE", "BLS aggregate · 100 GbE", "Ed25519 on-arrival · 10 GbE", "Ed25519 on-arrival · 100 GbE"]
floor = [1.971, 1.557, 0.817, 0.385]; km = [None, None, 22, 63]
fig, ax = plt.subplots(figsize=(6.4, 2.2))
cols = [GRID, GRID, BLUE_SOFT, NAVY]
bars = ax.barh(arch[::-1], floor[::-1], color=cols[::-1], height=0.55, edgecolor=[CRIT, CRIT, "none", "none"][::-1], linewidth=0.9)
for b, v, d in zip(bars, floor[::-1], km[::-1]):
    txt = f"{v:.2f} ms floor · infeasible" if d is None else f"{v:.2f} ms floor · ≤{d} km"
    ax.text(v + 0.03, b.get_y()+b.get_height()/2, txt, va="center", fontsize=8, fontweight="bold", color=CRIT if d is None else INK)
ax.axvline(1.0, color=CRIT, lw=1.1, ls=(0, (3, 2)))
ax.set_xlim(0, 2.9); ax.set_xlabel("p99 finality at zero network latency (ms)"); ax.grid(axis="y", visible=False)
ax.set_title("Which architecture can reach 1 ms? Integrated network + crypto Monte Carlo, n=21")
save(fig, "f7_architectures.png")

# ---- F8: end-to-end slot period vs distance ------------------------------------------
slot = [0.1, 0.25, 0.5]; dist = [58, 46, 18]
fig, ax = plt.subplots(figsize=(6.4, 2.3))
ax.plot(slot, dist, color=NAVY, lw=2, marker="o", ms=6, mec="white", mew=1.2)
for s_, d in zip(slot, dist):
    ax.annotate(f"{d} km", (s_, d), xytext=(7, 4), textcoords="offset points", fontsize=8, fontweight="bold", color=INK)
ax.text(0.42, 44, "32 ms slots today:\ne2e p99 = 32.6 ms\n(infeasible)", color=CRIT, fontsize=8, fontweight="bold", ha="center")
ax.set_xlim(0, 0.6); ax.set_ylim(0, 72)
ax.set_xlabel("slot period Δ_slot (ms)"); ax.set_ylabel("max validator distance (km)")
ax.set_title("End-to-end 1 ms needs pipelined sub-millisecond slots — distance budget vs slot period")
save(fig, "f8_e2e.png")

# ---- F9: hash attack costs ------------------------------------------------------------
qbits = [16, 20, 24, 28]; table = [246, 872, 3026, 15602]
fig, ax = plt.subplots(figsize=(6.4, 2.5))
qs = [2**b for b in range(14, 31)]
ax.plot([math.log2(q) for q in qs], [math.sqrt(q) for q in qs], color=BLUE_SOFT, lw=2)
ax.scatter(qbits, table, color=NAVY, s=36, edgecolor="white", linewidth=1.2, zorder=3)
ax.plot([14, 30], [1, 1], color=AMBER, lw=2)
ax.annotate("√q generic bound", (18, 2**9), xytext=(0, 10), textcoords="offset points", fontsize=8, fontweight="bold", color=INK, rotation=14)
label_end(ax, 30, 1, "v1 affine: O(1) inverse (Prop. E)", AMBER, dx=-4, dy=9, ha="right")
ax.annotate("v2 measured (BSGS)", (28, 15602), xytext=(6, -14), textcoords="offset points", ha="left", fontsize=8, fontweight="bold", color=INK)
ax.set_yscale("log"); ax.set_xlim(14, 30); ax.set_ylim(0.5, 1e5)
ax.set_xlabel("subgroup order q (bits)"); ax.set_ylabel("single-step inversion cost\n(group ops, log)")
ax.set_title("Appendix A — single-step inversion cost: v1 is free, v2 scales as √q")
save(fig, "f9_hash.png")

# ---- F10: CvHP vs SHA-256 throughput --------------------------------------------------
fig, ax = plt.subplots(figsize=(6.4, 1.6))
names = ["CvHP (provably CR, 3072-bit)", "SHA-256"]; tp = [5.0e3, 421e6]
bars = ax.barh(names, tp, color=[AMBER, NAVY], height=0.5)
for b, v, t in zip(bars, tp, ["≈5 KB/s", "421 MB/s"]):
    ax.text(v*1.3, b.get_y()+b.get_height()/2, t, va="center", fontsize=8, fontweight="bold", color=INK)
ax.set_xscale("log"); ax.set_xlim(1e3, 1e10); ax.set_xlabel("hash throughput (bytes/s, log scale) — ≈84,000× gap")
ax.grid(axis="y", visible=False)
ax.set_title("Proposition J — provable collision resistance costs ≈84,000× throughput")
save(fig, "f10_cvhp.png")
print("ok", sorted(os.listdir(OUT)))
