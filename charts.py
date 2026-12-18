"""Графики для отчёта. Работают и без графического интерфейса."""

from collections import Counter

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

from analysis import LEVELS

COLORS = dict(zip(LEVELS, ["#188276", "#D99A28", "#DF632F", "#B3294C"]))
INK = "#182C43"


def draw_bars(path, title, subtitle, labels, values, colors, maximum=None):
    fig, ax = plt.subplots(figsize=(8, 4.3))
    fig.subplots_adjust(left=0.23, right=0.92, bottom=0.14, top=0.76)
    fig.text(0.055, 0.875, title, fontsize=17, weight="bold", color=INK)
    fig.text(0.055, 0.803, subtitle, fontsize=10, color="#52677D")
    bars = ax.barh(labels, values, color=colors, height=0.53)
    ax.invert_yaxis()
    ax.set_axisbelow(True)
    ax.grid(axis="x", color="#E5EBF2")
    ax.spines[:].set_visible(False)
    ax.tick_params(axis="both", length=0, pad=9, colors=INK)
    ax.xaxis.set_major_locator(MaxNLocator(nbins=5, integer=True))
    ax.set_xlim(0, maximum or max(1, max(values, default=0)))
    ax.bar_label(bars, padding=6, color=INK, weight="bold")
    if not labels:
        ax.text(0.5, 0.5, "Нет данных об угрозах", ha="center",
                transform=ax.transAxes, color=INK)
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_reports(threats, folder):
    top = threats[:5]
    draw_bars(
        folder / "top_ips.png", "IP-адреса с наибольшим риском",
        "До пяти адресов  /  Оценка по шкале от 0 до 100",
        [row["ip"] for row in top], [row["risk_score"] for row in top],
        [COLORS[row["risk_level"]] for row in top], maximum=100,
    )
    counts = Counter(row["risk_level"] for row in threats)
    levels = LEVELS[::-1]
    draw_bars(
        folder / "risk_levels.png", "Распределение угроз по уровню риска",
        f"Уникальных IP-адресов с признаками угрозы: {len(threats)}",
        levels, [counts[level] for level in levels],
        [COLORS[level] for level in levels],
    )
