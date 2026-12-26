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



rules = ["no rule", "lock on\ncertificate", "lock on\nlast vote"]
viol = {"equivocate":[100,77.4,0], "fork":[100,99.9,0], "split & withhold":[0,0,0]}
live = {"equivocate":[100,97.5,72.6], "fork":[100,84.8,30.3], "split & withhold":[71.3,71.3,4.4]}
cols = {"equivocate":NAVY, "fork":AMBER, "split & withhold":TEAL}
import numpy as np
x = np.arange(len(rules)); w = 0.26
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.4, 2.5))
for i,(k,c) in enumerate(cols.items()):
    b1=a1.bar(x+(i-1)*w, viol[k], w-0.03, color=c, label=k)
    b2=a2.bar(x+(i-1)*w, live[k], w-0.03, color=c)
    for r,v in zip(b1,viol[k]): a1.text(r.get_x()+r.get_width()/2, v+2, f"{v:.0f}", ha="center", fontsize=6.5, color=INK)
    for r,v in zip(b2,live[k]): a2.text(r.get_x()+r.get_width()/2, v+2, f"{v:.0f}", ha="center", fontsize=6.5, color=INK)
for a,t in ((a1,"Runs with a safety violation (%)"),(a2,"Slots certified (%)")):
    a.set_xticks(x); a.set_xticklabels(rules, fontsize=7.5); a.set_ylim(0,115); a.set_title(t, fontsize=8.5); a.grid(axis="x", visible=False)
a1.legend(loc="upper right", fontsize=7, title="adversary", title_fontsize=7)
fig.suptitle("The pipelining lock dilemma — certificate locks fork, vote locks stall (1,500 runs per bar)", x=0.02, ha="left", fontsize=9.5, fontweight="bold", color=INK)
fig.tight_layout(); save(fig, "f14_lock_dilemma.png"); print("ok")
