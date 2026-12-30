"""Generate the diagnostic figure from the run ledger and the local caps."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter
from pathlib import Path
import csv
from fractions import Fraction

root = Path(__file__).resolve().parent.parent
rows = [
    r
    for r in csv.DictReader((root / "data" / "dead_end_ledger.csv").open())
    if r["run"] == "final"
]
navy, teal, gray, sand = "#132f46", "#007568", "#476274", "#d7e2e8"
plt.rcParams.update(
    {
        "font.size": 10,
        "text.color": navy,
        "axes.labelcolor": gray,
        "xtick.color": gray,
        "ytick.color": navy,
        "font.family": "DejaVu Sans",
    }
)
fig, (a, b) = plt.subplots(1, 2, figsize=(11.6, 4.9), gridspec_kw={"width_ratios": [1, 1.1]})
fig.subplots_adjust(left=0.066, right=0.975, bottom=0.22, top=0.735, wspace=0.33)
fig.text(0.033, 0.91, "Decycling the binary hypercube", weight="bold", fontsize=18)
fig.text(
    0.033,
    0.85,
    "Lower bounds on vertex deletions  /  Exact rational local certificates (Q9 to Q13)",
    color=gray,
    fontsize=11,
)
a.set_title("A    Published gap closed", loc="left", fontsize=12, weight="bold", pad=13)
for i, r in enumerate(rows):
    lo, hi, new = (int(r[k]) for k in ["prior_lb", "prior_ub", "lb"])
    p = (new - lo) / (hi - lo)
    a.barh(i, 1, color=sand, height=0.56)
    a.barh(i, p, color=teal, height=0.56)
    a.text(0.025, i, f"{new - lo} of {hi - lo}", color="white", weight="bold", va="center")
    a.text(0.973, i, f"{p:.0%}", ha="right", va="center", weight="bold")
a.set_yticks(range(5), [r["graph"] for r in rows])
a.set_xticks([0, 0.25, 0.5, 0.75, 1])
a.xaxis.set_major_formatter(PercentFormatter(1))
a.set_xlim(0, 1)
a.invert_yaxis()
a.set_xlabel("Fraction of Pike (2003) / Zou (2006) interval eliminated", labelpad=9)
b.set_title("B    Worst local load as a share of the cap", loc="left", fontsize=12, weight="bold", pad=13)
b.axhline(1, color=gray, ls=":", lw=1.1)
for i, line in enumerate((root / "certificates" / "certificate.txt").read_text().splitlines()):
    n, lb, unit, cap, *costs = map(int, line.split())
    b.plot(
        range(1, n),
        [float(Fraction(v, cap)) for v in costs],
        marker=["o", "s", "^", "D", "v"][i],
        ms=4,
        lw=1.4,
        color=[navy, "#34699a", "#b05930", "#8561a0", teal][i],
        label=f"Q{n}",
    )
b.set_xticks(range(1, 13))
b.set_ylim(0.18, 1.04)
b.set_yticks([0.2, 0.4, 0.6, 0.8, 1])
b.yaxis.set_major_formatter(PercentFormatter(1))
b.set_xlabel("Retained edges opposite one deleted edge", labelpad=9)
b.legend(frameon=False, loc="lower right", ncol=2, fontsize=9)
for ax in (a, b):
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.tick_params(length=0, pad=6)
    ax.set_axisbelow(True)
    ax.grid(axis="x" if ax == a else "y", color="#edf0f3")
fig.text(
    0.033,
    0.037,
    "Sources: Pike (2003) via Zou (2006) Table 2.2  |  A(n,4): Best et al. (1978), Ostergard et al. (1999)  |  Exact local certificates",
    fontsize=9,
    color=gray,
)
fig.savefig(root / "figures" / "diagnostic.png", dpi=300, facecolor="white")
