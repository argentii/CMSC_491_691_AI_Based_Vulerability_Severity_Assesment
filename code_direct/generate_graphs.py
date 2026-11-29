"""Create presentation charts from saved analyses. No API calls or slide modifications.

Run from the repository root:
  .venv/bin/python -m pip install -r code_direct/requirements-plots.txt
  .venv/bin/python code_direct/generate_graphs.py

Graph-only PNG (300 dpi) and SVG versions are saved in code_direct/graphs/ by default.
"""
import argparse
from collections import Counter
import json
import math
from pathlib import Path

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError as error:
    raise SystemExit("Install plotting dependencies: python -m pip install -r code_direct/requirements-plots.txt") from error

HERE = Path(__file__).resolve().parent
CATEGORIES = ("neutral", "alarmist", "downplaying", "verbose")
LABELS = [name.capitalize() for name in CATEGORIES]
GOLD = "#B78300"
GRAY = "#4B5563"
TEXT = "#17212B"
GRID = "#E5E7EB"


def load_json(path):
    if not path.exists():
        raise ValueError(f"Missing {path}. Run the corresponding analysis/comparison script first.")
    return json.loads(path.read_text(encoding="utf-8"))


def percent(metric, key):
    value = metric.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError(f"Cannot plot missing/invalid {key}; finish the assessments and analysis first.")
    return value * 100


def style_axis(ax, horizontal=False):
    ax.set_axisbelow(True)
    ax.grid(axis="x" if horizontal else "y", color=GRID, linewidth=0.8)
    for name in ("top", "right"):
        ax.spines[name].set_visible(False)
    ax.spines["left"].set_color(GRID)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0, pad=9, colors=TEXT)
    if horizontal:
        ax.set_xlim(0, 100)
        ax.set_xticks(range(0, 101, 20))
        ax.set_xlabel("Percentage (%)", labelpad=10)
    else:
        ax.set_ylim(0, 100)
        ax.set_yticks(range(0, 101, 20))
        ax.set_ylabel("Percentage (%)", labelpad=10)


def grouped_bars(ax, labels, left_values, right_values, left_label, right_label):
    width = 0.32
    x = list(range(len(labels)))
    left = ax.bar([i - width / 2 for i in x], left_values, width,
                  label=left_label, color=GRAY)
    right = ax.bar([i + width / 2 for i in x], right_values, width,
                   label=right_label, color=GOLD)
    for bars in (left, right):
        ax.bar_label(bars, labels=[f"{bar.get_height():.2f}%" for bar in bars],
                     padding=6, fontsize=11, color=TEXT)
    ax.set_xticks(x, labels)
    style_axis(ax)


def save(fig, output, name):
    for ext in ("png", "svg"):
        path = output / f"{name}.{ext}"
        fig.savefig(path, dpi=300, facecolor="white", bbox_inches="tight", pad_inches=0.15)
        print(path)
    plt.close(fig)


def rq1(analysis, output):
    metrics = [analysis["by_category"][name] for name in CATEGORIES]
    accuracy = [percent(m, "nvd_accuracy") for m in metrics]
    flips = [percent(m, "modal_flip_rate") for m in metrics]
    fig, ax = plt.subplots(figsize=(12.8, 7.2))
    fig.subplots_adjust(left=0.09, right=0.97, top=0.97, bottom=0.13)
    grouped_bars(ax, LABELS, accuracy, flips, "Accuracy", "Flip rate")
    ax.set_xlabel("Rewrite category", labelpad=12)
    ax.legend(loc="upper left", frameon=False)
    save(fig, output, "rq1_rewrite_effects")


def rq2(without, with_code, output):
    fig, axes = plt.subplots(1, 2, figsize=(13.6, 7.2), sharey=True)
    fig.subplots_adjust(left=0.14, right=0.98, top=0.86, bottom=0.13, wspace=0.25)
    for ax, key, title in zip(axes, ("nvd_accuracy", "modal_flip_rate"),
                              ("Accuracy", "Flip rate")):
        positions = list(range(len(CATEGORIES)))
        for analysis, offset, color, label in (
            (without, -0.19, GRAY, "Without code"),
            (with_code, 0.19, GOLD, "With code"),
        ):
            values = [percent(analysis["by_category"][name], key) for name in CATEGORIES]
            bars = ax.barh([y + offset for y in positions], values, height=0.30,
                           color=color, label=label, zorder=3)
            ax.bar_label(bars, labels=[f"{value:.2f}%" for value in values],
                         padding=7, fontsize=11, color=TEXT)
        ax.set_title(title, fontsize=14, pad=17)
        ax.set_yticks(positions, LABELS)
        ax.set_ylim(len(CATEGORIES) - 0.45, -0.55)
        style_axis(ax, horizontal=True)
    axes[0].set_ylabel("Rewrite category", labelpad=14)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.56, 1.0),
               ncol=2, frameon=False)
    save(fig, output, "rq2_code_effects")


def rq3(without, with_code, output):
    comparisons = [without, with_code]
    fig, axes = plt.subplots(1, 2, figsize=(12.8, 7.2))
    fig.subplots_adjust(left=0.075, right=0.98, top=0.87, bottom=0.13, wspace=0.22)
    for ax, key, title in zip(axes, ("nvd_accuracy", "modal_flip_rate"),
                              ("Accuracy", "Flip rate")):
        direct = [percent(c["overall"]["direct"], key) for c in comparisons]
        metric = [percent(c["overall"]["metricwise"], key) for c in comparisons]
        grouped_bars(ax, ["Without code", "With code"], direct, metric, "Direct", "Metric-wise")
        ax.set_title(title, fontsize=14, pad=17)
        ax.set_xlabel("Evidence condition", labelpad=12)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.55, 1.0), ncol=2, frameon=False)
    save(fig, output, "rq3_assessment_methods")


def dataset_distribution(analysis_dir, output):
    path = analysis_dir / "data" / "cves.jsonl"
    if not path.exists():
        print(f"Skipping dataset chart: {path} not found")
        return
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len({row["cve_id"] for row in rows}) != len(rows):
        raise ValueError("Duplicate CVE identifiers in selection")
    counts = Counter(row["nvd_band"] for row in rows)
    labels = [name for name in ("Low", "Medium", "High", "Critical") if counts[name]]
    values = [counts[name] for name in labels]
    if not values:
        raise ValueError("No selected CVEs to plot")
    fig, ax = plt.subplots(figsize=(12.8, 7.2))
    fig.subplots_adjust(left=0.09, right=0.97, top=0.97, bottom=0.13)
    bars = ax.bar(labels, values, color=GOLD, width=0.52)
    ax.bar_label(bars, padding=8, fontsize=15, color=TEXT)
    ax.set_ylim(0, max(values) + 1)
    ax.set_yticks(range(max(values) + 2))
    ax.set_ylabel("Number of CVEs", labelpad=12)
    ax.set_xlabel("NVD CVSS v3.1 severity", labelpad=12)
    ax.set_axisbelow(True)
    ax.grid(axis="y", color=GRID)
    for name in ("top", "right"):
        ax.spines[name].set_visible(False)
    save(fig, output, "dataset_severity_distribution")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis-dir", type=Path, default=HERE, help="directory containing saved analysis JSON files")
    parser.add_argument("--output-dir", type=Path, default=HERE / "graphs", help="destination for PNG and SVG charts")
    args = parser.parse_args()
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 12, "text.color": TEXT,
                         "axes.labelcolor": TEXT, "axes.titlecolor": TEXT, "svg.fonttype": "none"})
    try:
        without = load_json(args.analysis_dir / "analysis_description_only.json")
        with_code = load_json(args.analysis_dir / "analysis.json")
        methods_without = load_json(args.analysis_dir / "method_comparison_description_only.json")
        methods_with = load_json(args.analysis_dir / "method_comparison.json")
        inputs = [without, with_code, methods_without, methods_with]
        if len({a.get("model") for a in inputs}) != 1:
            raise ValueError("Input analyses use different Jev models")
        if len({a.get("repeat_limit") for a in inputs}) != 1:
            raise ValueError("Input analyses use different repeat limits; regenerate them consistently")
        selections = [sorted(a.get("selected_cve_ids", [])) for a in inputs]
        if not selections[0] or any(ids != selections[0] for ids in selections[1:]):
            raise ValueError("Input analyses must use the same selected CVEs")
        if without.get("evidence") != "description_only" or with_code.get("evidence") != "description_plus_code":
            raise ValueError("Direct analyses are assigned to the wrong evidence condition")
        if methods_without.get("evidence") != "description_only" or methods_with.get("evidence") != "description_plus_code":
            raise ValueError("Method comparisons are assigned to the wrong evidence condition")
        for comparison in (methods_without, methods_with):
            coverage = comparison["coverage"]
            if coverage["groups_with_matched_results"] != coverage["description_groups"]:
                raise ValueError("Finish both conditions before plotting complete method comparisons")
            expected = coverage.get("expected_repeat_pairs")
            if expected is not None and coverage["matched_repeat_pairs"] != expected:
                raise ValueError("Method comparison has missing repeat pairs")
        args.output_dir.mkdir(parents=True, exist_ok=True)
        rq1(without, args.output_dir)
        rq2(without, with_code, args.output_dir)
        rq3(methods_without, methods_with, args.output_dir)
        dataset_distribution(args.analysis_dir, args.output_dir)
    except (ValueError, KeyError, json.JSONDecodeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
