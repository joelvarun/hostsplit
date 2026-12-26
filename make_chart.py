"""Render docs/before_after.png from the numbers demo.py measured."""

import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
GRID = "#dedcd6"
HOSTSPLIT = "#2a78d6"
WINDOWS = "#eb6834"


def style(ax):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_2, labelsize=9, length=3, width=0.8)
    ax.grid(axis="y", color=GRID, linewidth=0.7, zorder=0)
    ax.set_axisbelow(True)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "results.json"), encoding="utf-8") as fh:
        r = json.load(fh)

    grouped = r["baselines"]["grouped"]
    split = r["baselines"]["split"]
    floor = r["zero_excess_floor"]
    frontier = r["frontier"]
    xs = [p for p, _ in frontier]
    ys = [v for _, v in frontier]
    by_budget = dict(frontier)

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(11.6, 4.35), dpi=170, gridspec_kw={"width_ratios": [1.45, 1]}
    )
    fig.patch.set_facecolor(SURFACE)

    # --- left: the frontier Windows never computes -----------------------
    style(ax1)
    ax1.plot(xs, ys, color=HOSTSPLIT, linewidth=2.0, zorder=3,
             label="hostsplit exact frontier")
    ax1.plot(
        [grouped["processes"], split["processes"]],
        [grouped["excess"], split["excess"]],
        linestyle="none", marker="o", markersize=9, color=WINDOWS,
        markeredgecolor=SURFACE, markeredgewidth=2, zorder=5,
        label="the two settings Windows ships",
    )
    ax1.annotate(
        f"grouped mode\n{grouped['processes']} processes\n"
        f"{grouped['excess']} excess grants",
        xy=(grouped["processes"], grouped["excess"]),
        xytext=(grouped["processes"] + 14, grouped["excess"] - 60),
        fontsize=8.5, color=INK_2, va="top",
    )
    ax1.annotate(
        f"split mode\n{split['processes']} processes\n0 excess grants",
        xy=(split["processes"], split["excess"]),
        xytext=(split["processes"] + 4, 980),
        fontsize=8.5, color=INK_2, ha="right",
        arrowprops=dict(arrowstyle="-", color=GRID, linewidth=1.0),
    )
    mid = 90
    ax1.annotate(
        f"{mid} processes: {by_budget[mid]} excess grants",
        xy=(mid, by_budget[mid]),
        xytext=(mid + 26, by_budget[mid] + 330),
        fontsize=8.5, color=HOSTSPLIT,
        arrowprops=dict(arrowstyle="-", color=HOSTSPLIT, linewidth=1.0),
    )
    ax1.plot(
        [floor, split["processes"]], [0, 0], linestyle=(0, (4, 3)),
        color=WINDOWS, linewidth=1.6, zorder=4,
    )
    ax1.annotate(
        f"{split['processes'] - floor} processes spent for nothing",
        xy=((floor + split["processes"]) / 2, 0),
        xytext=((floor + split["processes"]) / 2, 265),
        fontsize=8.5, color=WINDOWS, ha="center",
        arrowprops=dict(arrowstyle="-", color=WINDOWS, linewidth=1.0),
    )
    ax1.annotate(
        f"zero excess reached at {floor}",
        xy=(floor, 0), xytext=(floor - 6, 560),
        fontsize=8.5, color=HOSTSPLIT, ha="right",
        arrowprops=dict(arrowstyle="-", color=HOSTSPLIT, linewidth=1.0),
    )
    ax1.set_xlabel("svchost host processes", fontsize=9.5, color=INK_2)
    ax1.set_ylabel("excess privilege grants", fontsize=9.5, color=INK_2)
    ax1.set_title(
        "Every point between the two Windows settings",
        fontsize=11, color=INK, loc="left", pad=10,
    )
    ax1.set_xlim(70, 258)
    ax1.set_ylim(-70, 2300)
    ax1.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{int(v)}"))
    legend = ax1.legend(frameon=False, fontsize=9, loc="upper right")
    for text in legend.get_texts():
        text.set_color(INK_2)

    # --- right: the matched before/after ---------------------------------
    style(ax2)
    labels = ["Windows\nsplit mode", "hostsplit\nplan"]
    values = [split["processes"], floor]
    colors = [WINDOWS, HOSTSPLIT]
    bars = ax2.bar(labels, values, width=0.5, color=colors, zorder=3)
    for bar, value in zip(bars, values):
        ax2.text(
            bar.get_x() + bar.get_width() / 2, value + 6, str(value),
            ha="center", va="bottom", fontsize=13, color=INK, fontweight="bold",
        )
    saved = split["processes"] - floor
    pct = 100.0 * saved / split["processes"]
    mem = r["memory"]
    ax2.text(
        0.5, -0.235,
        f"{saved} fewer host processes ({pct:.0f}%) for the same zero excess\n"
        f"at least {saved * mem['min_bytes'] / 1048576:.1f} MB of private working "
        f"set, typically {saved * mem['median_bytes'] / 1048576:.0f} MB",
        transform=ax2.transAxes, ha="center", va="top", fontsize=8.5, color=INK_2,
    )
    ax2.set_ylabel("host processes at zero excess grants", fontsize=9.5, color=INK_2)
    ax2.set_title(
        "Same privilege exposure, fewer processes",
        fontsize=11, color=INK, loc="left", pad=10,
    )
    ax2.set_ylim(0, split["processes"] * 1.18)

    fig.suptitle(
        "svchost host grouping on one real Windows 11 machine: "
        f"{r['services']} services, {r['groups']} groups",
        fontsize=12.5, color=INK, x=0.012, ha="left", y=0.985,
    )
    fig.tight_layout(rect=(0, 0.06, 1, 0.93))
    out = os.path.join(here, "docs", "before_after.png")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    fig.savefig(out, facecolor=SURFACE, bbox_inches="tight", pad_inches=0.22)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
