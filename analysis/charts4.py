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




import numpy as np
adv = ["equivocate","fork","split &\nwithhold","hidden\ncertificate"]
A_V  = [61.5, 7.5, 6.6, 7.1]; A_Vp = [97.6, 73.3, 70.3, 70.5]
viol_A = [0,0,0,0]; viol_B = [122/6, 100, 0, 99]
x = np.arange(4); w = 0.38
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.4, 2.5))
b=a1.bar(x-w/2, A_V, w-0.04, color=BLUE_SOFT, label="Rule V (no recovery)")
c=a1.bar(x+w/2, A_Vp, w-0.04, color=NAVY, label="Rule V+ (TC recovery)")
for bb,v in list(zip(b,A_V))+list(zip(c,A_Vp)): a1.text(bb.get_x()+bb.get_width()/2, v+2, f"{v:.0f}", ha="center", fontsize=6.5, color=INK)
a1.set_title("Slots certified (%), 2q > n+3f", fontsize=8.5); a1.set_ylim(0,115); a1.legend(fontsize=6.5, loc="upper right")
b=a2.bar(x-w/2, viol_A, w-0.04, color=NAVY, label="2q > n+3f (n=21, f=4, q=17)")
c=a2.bar(x+w/2, viol_B, w-0.04, color=CRIT, label="2q ≤ n+3f (n=21, f=6, q=14)")
for bb,v in list(zip(b,viol_A))+list(zip(c,viol_B)): a2.text(bb.get_x()+bb.get_width()/2, v+2, f"{v:.0f}", ha="center", fontsize=6.5, color=INK)
a2.set_title("Runs violating safety under V+ (%)", fontsize=8.5); a2.set_ylim(0,150); a2.legend(fontsize=6.5, loc="upper left")
for a in (a1,a2): a.set_xticks(x); a.set_xticklabels(adv, fontsize=7); a.grid(axis="x", visible=False)
fig.suptitle("Theorem A'' — timeout-certificate recovery: safe and live when 2q > n + 3f, unsafe otherwise (600 runs/bar)", x=0.02, ha="left", fontsize=9.5, fontweight="bold", color=INK)
fig.tight_layout(); save(fig, "f15_recovery.png"); print("ok")
