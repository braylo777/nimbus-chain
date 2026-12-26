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


# F11 validator scaling
ns=[21,64,100]; km=[62.6,58.8,28.7]
fig, ax = plt.subplots(figsize=(6.4, 2.3))
ax.plot(ns, km, color=NAVY, lw=2, marker="o", ms=6, mec="white", mew=1.2)
for n_,k_ in zip(ns,km): ax.annotate(f"{k_:.0f} km", (n_,k_), xytext=(6,5), textcoords="offset points", fontsize=8, fontweight="bold", color=INK)
ax.scatter([150],[0], marker="x", s=60, color=CRIT, linewidths=2, zorder=3)
ax.annotate("n=150: infeasible\n(p99 floor 1.16 ms)", (150,0), xytext=(-8,14), textcoords="offset points", ha="right", fontsize=8, fontweight="bold", color=CRIT)
ax.set_xlim(0,165); ax.set_ylim(-4,75); ax.set_xlabel("validators n (equal stake), 8 verify cores, 100 GbE"); ax.set_ylabel("max distance (km)")
ax.set_title("How many validators can a 1 ms chain have? Distance budget vs validator count")
save(fig, "f11_scaling.png")

# F12 stake skew: small multiples
sx=["equal\n(s=0)","s=0.5","s=1.0","s=1.5"]; nak=[8,4,2,1]; kmz=[62.6,59.6,51.5,51.5]
fig, (a1,a2) = plt.subplots(1,2, figsize=(6.4, 2.3))
b=a1.bar(sx, nak, color=[NAVY,BLUE_SOFT,AMBER,CRIT], width=0.62)
for r,v in zip(b,nak): a1.text(r.get_x()+r.get_width()/2, v+0.15, str(v), ha="center", fontsize=8, fontweight="bold", color=INK)
a1.set_title("Validators needed to break safety (>1/3)", fontsize=8.5); a1.set_ylim(0,9.5); a1.grid(axis="x", visible=False)
b=a2.bar(sx, kmz, color=[NAVY,BLUE_SOFT,AMBER,CRIT], width=0.62)
for r,v in zip(b,kmz): a2.text(r.get_x()+r.get_width()/2, v+1, f"{v:.0f}", ha="center", fontsize=8, fontweight="bold", color=INK)
a2.set_title("1 ms distance budget (km)", fontsize=8.5); a2.set_ylim(0,72); a2.grid(axis="x", visible=False)
for a in (a1,a2): a.tick_params(axis="x", labelsize=7.5)
fig.suptitle("Zipf-skewed stake, n=21: concentration costs decentralization AND latency", x=0.02, ha="left", fontsize=9.5, fontweight="bold", color=INK)
fig.tight_layout()
save(fig, "f12_skew.png")

# F13 Merkle birthday
kk=[16,20,24]; obs=[311,1088,5002]
fig, ax = plt.subplots(figsize=(6.4, 2.2))
xs=list(range(14,27))
ax.plot(xs, [1.2533*math.sqrt(2**x) for x in xs], color=BLUE_SOFT, lw=2)
ax.scatter(kk, obs, color=NAVY, s=40, edgecolor="white", linewidth=1.2, zorder=3)
for x,y in zip(kk,obs): ax.annotate(f"{y:,}", (x,y), xytext=(6,-10), textcoords="offset points", fontsize=8, fontweight="bold", color=INK)
ax.annotate("√(π/2)·2^(k/2) birthday bound", (17, 1.2533*math.sqrt(2**17)), xytext=(0,10), textcoords="offset points", fontsize=8, fontweight="bold", color=INK, rotation=12)
ax.set_yscale("log"); ax.set_xlabel("hash output width k (bits, truncated SHA-256)"); ax.set_ylabel("trees until root collision")
ax.set_title("Lemma 9 executed — root collisions cost the birthday bound; 48/48 extracted a hash collision")
save(fig, "f13_merkle.png")
print("ok")
