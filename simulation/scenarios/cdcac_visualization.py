import argparse
import hashlib
import json

from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np


ALGORITHMS = {
    "individual_risk": "Individual Risk",
    "temporal_only": "Temporal Only",
    "communication_aware": "Communication Aware",
    "proposed_cdcac": "Proposed CDCAC"
}

COLORS = [
    "#64748B",
    "#2563EB",
    "#0D9488",
    "#D97706"
]


def configure_style():

    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 11,
        "axes.titlesize": 15,
        "axes.labelsize": 11,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.18,
        "axes.axisbelow": True,
        "figure.facecolor": "white",
        "savefig.facecolor": "white",
        "savefig.dpi": 300
    })


def save_figure(figure, directory, name):

    figure.savefig(
        directory / f"{name}.png",
        bbox_inches="tight"
    )

    figure.savefig(
        directory / f"{name}.pdf",
        bbox_inches="tight"
    )

    plt.close(figure)

    print(f"[PASS] {name}")


def comparative_metrics(report, output):

    metrics = report["metrics"]

    names = list(ALGORITHMS)

    positions = np.arange(len(names))

    figure, axis = plt.subplots(
        figsize=(12, 6),
        layout="constrained"
    )

    for index, field in enumerate(
        ("precision", "recall", "f1_score")
    ):

        values = [
            metrics[name][field] * 100
            for name in names
        ]

        bars = axis.bar(
            positions + (index - 1) * 0.24,
            values,
            width=0.23,
            color=COLORS[index],
            label=field.replace("_", " ").title()
        )

        axis.bar_label(
            bars,
            fmt="%.1f",
            fontsize=9,
            padding=3
        )

    axis.set_xticks(
        positions,
        [ALGORITHMS[name] for name in names]
    )

    axis.set_ylim(0, 118)
    axis.set_ylabel("Score (%)")
    axis.set_title("Comparative Detection Effectiveness")
    axis.legend(loc="upper right", frameon=False)

    save_figure(
        figure,
        output,
        "comparative_detection"
    )


def scenario_heatmap(report, output):

    rows = report["scenario_results"]

    scenarios = list(dict.fromkeys(
        row["scenario"] for row in rows
    ))

    matrix = np.zeros(
        (len(scenarios), len(ALGORITHMS))
    )

    for row in rows:

        y = scenarios.index(row["scenario"])
        x = list(ALGORITHMS).index(row["algorithm"])

        matrix[y, x] = row["accuracy"] * 100

    figure, axis = plt.subplots(
        figsize=(12, 8),
        layout="constrained"
    )

    image = axis.imshow(
        matrix,
        cmap="RdYlGn",
        vmin=0,
        vmax=100,
        aspect="auto"
    )

    axis.grid(False)

    axis.set_xticks(
        range(len(ALGORITHMS)),
        list(ALGORITHMS.values()),
        rotation=15,
        ha="right"
    )

    axis.set_yticks(
        range(len(scenarios)),
        [
            name.replace("_", " ").title()
            for name in scenarios
        ]
    )

    for row in range(matrix.shape[0]):

        for column in range(matrix.shape[1]):

            axis.text(
                column,
                row,
                f"{matrix[row, column]:.0f}%",
                ha="center",
                va="center",
                color="black",
                fontweight="bold"
            )

    axis.set_title("Scenario-Level Classification Accuracy")

    figure.colorbar(
        image,
        ax=axis,
        label="Correct classifications (%)"
    )

    save_figure(
        figure,
        output,
        "scenario_accuracy_heatmap"
    )


def scalability_charts(report, output):

    figure, axes = plt.subplots(
        2, 2,
        figsize=(13, 9),
        layout="constrained"
    )

    for column, workload in enumerate(
        ("sparse", "dense")
    ):

        records = sorted(
            [
                row for row in report["results"]
                if row["workload"] == workload
                and row["status"] == "completed"
            ],
            key=lambda row: row["input_observations"]
        )

        if not records:
            continue

        x = [
            row["input_observations"]
            for row in records
        ]

        axes[0, column].plot(
            x,
            [
                row["p95_wall_ms"]
                for row in records
            ],
            marker="o",
            linewidth=2.5,
            color=COLORS[column + 1]
        )

        axes[0, column].set_title(
            f"{workload.title()} Graph Latency"
        )

        axes[0, column].set_xlabel("Risk observations")
        axes[0, column].set_ylabel("P95 latency (ms)")

        axes[1, column].plot(
            x,
            [
                row["peak_process_memory_mib"]
                for row in records
            ],
            marker="s",
            linewidth=2.5,
            color=COLORS[column + 2]
        )

        axes[1, column].set_title(
            f"{workload.title()} Graph Memory"
        )

        axes[1, column].set_xlabel("Risk observations")
        axes[1, column].set_ylabel("Peak RSS (MiB)")
        axes[1, column].set_ylim(bottom=0)

    figure.suptitle(
        "CDCAC Synthetic Graph Scalability",
        fontsize=17,
        fontweight="bold"
    )

    save_figure(
        figure,
        output,
        "graph_scalability"
    )


def sensitivity_charts(report, output):

    baseline = report["results"][0]

    parameters = (
        (
            "minimum_device_risk",
            "Minimum Device Risk",
            "correlation"
        ),
        (
            "temporal_window_seconds",
            "Temporal Window (seconds)",
            "correlation"
        ),
        (
            "alert_threshold",
            "Propagation Alert Threshold",
            "propagation"
        )
    )

    figure, axes = plt.subplots(
        1, 3,
        figsize=(15, 5.5),
        layout="constrained"
    )

    for axis, (parameter, label, section) in zip(
        axes, parameters
    ):

        default_value = baseline[
            "configuration"
        ][section][parameter]

        values = [
            (row["value"], row["metrics"])
            for row in report["results"]
            if row["parameter"] == parameter
        ]

        values.append(
            (default_value, baseline["metrics"])
        )

        values.sort(key=lambda item: item[0])

        x = [item[0] for item in values]

        for index, metric in enumerate(
            ("precision", "recall", "f1_score")
        ):

            axis.plot(
                x,
                [
                    item[1][metric] * 100
                    for item in values
                ],
                marker="o",
                color=COLORS[index],
                linewidth=2,
                label=metric.replace("_", " ").title()
            )

        axis.axvline(
            default_value,
            linestyle="--",
            color="#334155",
            alpha=0.65,
            label="Current policy"
        )

        axis.set_title(label)
        axis.set_xlabel("Experimental value")
        axis.set_ylabel("Score (%)")
        axis.set_ylim(0, 105)
        axis.set_xticks(x)
        axis.legend(fontsize=8, frameon=False)

    figure.suptitle(
        "CDCAC Parameter Sensitivity",
        fontsize=17,
        fontweight="bold"
    )

    save_figure(
        figure,
        output,
        "parameter_sensitivity"
    )


def archive_source(path, output, filename):

    contents = path.read_bytes()

    destination = output / filename

    destination.write_bytes(contents)

    return {
        "filename": filename,
        "sha256": hashlib.sha256(contents).hexdigest()
    }


def main():

    parser = argparse.ArgumentParser(
        description="Generate CDCAC research visualizations"
    )

    parser.add_argument(
        "--benchmark-dir",
        required=True,
        type=Path
    )

    parser.add_argument(
        "--scalability-dir",
        required=True,
        type=Path
    )

    parser.add_argument(
        "--sensitivity-dir",
        required=True,
        type=Path
    )

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    args = parser.parse_args()

    sources = {
        "comparative_summary.json":
            args.benchmark_dir / "summary.json",

        "scenario_analysis.json":
            args.benchmark_dir / "scenario_analysis.json",

        "scalability.json":
            args.scalability_dir / "scalability.json",

        "sensitivity.json":
            args.sensitivity_dir / "sensitivity.json"
    }

    reports = {
        name: json.loads(path.read_text())
        for name, path in sources.items()
    }

    output = args.output

    output.mkdir(parents=True, exist_ok=False)

    data = output / "source_data"

    data.mkdir()

    manifest = [
        archive_source(path, data, name)
        for name, path in sources.items()
    ]

    (data / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )

    configure_style()

    comparative_metrics(
        reports["comparative_summary.json"],
        output
    )

    scenario_heatmap(
        reports["scenario_analysis.json"],
        output
    )

    scalability_charts(
        reports["scalability.json"],
        output
    )

    sensitivity_charts(
        reports["sensitivity.json"],
        output
    )

    print("\n[PASS] Experimental source reports archived")
    print("[PASS] SHA-256 source checksums recorded")
    print("[PASS] PNG and vector PDF figures generated")
    print("Output:", output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
