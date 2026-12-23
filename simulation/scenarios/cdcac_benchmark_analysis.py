import argparse
import csv
import json
import math

from pathlib import Path

from simulation.scenarios.cdcac_benchmark import (
    SCENARIOS,
    calculate_metrics
)


ALGORITHMS = (
    "individual_risk",
    "temporal_only",
    "communication_aware",
    "proposed_cdcac"
)


def parse_boolean(value):

    if value == "True":
        return True

    if value == "False":
        return False

    raise ValueError(f"Invalid boolean: {value}")


def load_predictions(path):

    records = []

    with path.open(newline="") as source:

        for row in csv.DictReader(source):

            latency = float(row["latency_ms"])

            if not math.isfinite(latency) or latency < 0:
                raise ValueError("Invalid execution latency")

            records.append({
                "algorithm": row["algorithm"],
                "scenario": row["scenario"],
                "trial": int(row["trial"]),
                "ground_truth": parse_boolean(
                    row["ground_truth"]
                ),
                "detected": parse_boolean(row["detected"]),
                "correct": parse_boolean(row["correct"]),
                "latency_ms": latency
            })

    return records


def validate_records(records, trials):

    if trials <= 0:
        raise ValueError("Invalid trial count")

    expected = {
        (algorithm, scenario, trial)
        for algorithm in ALGORITHMS
        for scenario in SCENARIOS
        for trial in range(trials)
    }

    observed = set()

    for row in records:

        key = (
            row["algorithm"],
            row["scenario"],
            row["trial"]
        )

        if key not in expected:
            raise ValueError(f"Unexpected benchmark record: {key}")

        if key in observed:
            raise ValueError(f"Duplicate benchmark record: {key}")

        observed.add(key)

        if row["ground_truth"] != SCENARIOS[row["scenario"]]:
            raise ValueError("Ground-truth mismatch")

        expected_correct = (
            row["ground_truth"] == row["detected"]
        )

        if row["correct"] != expected_correct:
            raise ValueError("Incorrect prediction classification")

        latency = row["latency_ms"]

        if not math.isfinite(latency) or latency < 0:
            raise ValueError("Invalid execution latency")

    if observed != expected:
        raise ValueError("Incomplete benchmark records")


def scenario_analysis(records):

    results = []

    for scenario, ground_truth in SCENARIOS.items():

        for algorithm in ALGORITHMS:

            selected = [
                row for row in records
                if row["scenario"] == scenario
                and row["algorithm"] == algorithm
            ]

            metrics = calculate_metrics(selected)

            detections = sum(
                row["detected"]
                for row in selected
            )

            results.append({
                "scenario": scenario,
                "algorithm": algorithm,
                "ground_truth": ground_truth,
                "samples": len(selected),
                "detections": detections,
                "errors": (
                    metrics["false_positive"]
                    + metrics["false_negative"]
                ),
                "false_positive": metrics["false_positive"],
                "false_negative": metrics["false_negative"],
                "accuracy": metrics["accuracy"],
                "p95_latency_ms": metrics["p95_latency_ms"]
            })

    return results


def paired_comparison(records):

    indexed = {
        (
            row["algorithm"],
            row["scenario"],
            row["trial"]
        ): row

        for row in records
    }

    proposed = [
        row for row in records
        if row["algorithm"] == "proposed_cdcac"
    ]

    comparisons = {}

    for baseline in ALGORITHMS:

        if baseline == "proposed_cdcac":
            continue

        results = {
            "both_correct": 0,
            "only_cdcac_correct": 0,
            "only_baseline_correct": 0,
            "both_incorrect": 0
        }

        for row in proposed:

            other = indexed[(
                baseline,
                row["scenario"],
                row["trial"]
            )]

            if row["correct"] and other["correct"]:
                results["both_correct"] += 1

            elif row["correct"]:
                results["only_cdcac_correct"] += 1

            elif other["correct"]:
                results["only_baseline_correct"] += 1

            else:
                results["both_incorrect"] += 1

        comparisons[baseline] = results

    return comparisons


def analyze(records, trials):

    validate_records(records, trials)

    scenarios = scenario_analysis(records)

    overall = {
        algorithm: calculate_metrics([
            row for row in records
            if row["algorithm"] == algorithm
        ])
        for algorithm in ALGORITHMS
    }

    proposed = overall["proposed_cdcac"]

    reductions = {}

    for baseline in ALGORITHMS:

        if baseline == "proposed_cdcac":
            continue

        original = overall[baseline]["false_positive"]

        reductions[baseline] = (
            round(
                100 * (
                    original - proposed["false_positive"]
                ) / original,
                4
            )
            if original else None
        )

    return {
        "evaluation_type": "synthetic_scenario_analysis",
        "scenario_results": scenarios,
        "overall_metrics": overall,
        "paired_comparisons": paired_comparison(records),
        "false_positive_reduction_percent": reductions,
        "limitations": [
            "Results are conditional on the generated scenarios.",
            "Repeated templates are not independent real-world attacks.",
            "Paired comparisons are descriptive, not significance tests.",
            "No production policies or thresholds were modified."
        ]
    }


def main():

    parser = argparse.ArgumentParser(
        description="Analyze CDCAC benchmark predictions"
    )

    parser.add_argument(
        "--report-dir",
        required=True,
        type=Path
    )

    args = parser.parse_args()

    directory = args.report_dir

    manifest = json.loads(
        (directory / "summary.json").read_text()
    )

    records = load_predictions(
        directory / "predictions.csv"
    )

    report = analyze(
        records,
        manifest["trials_per_scenario"]
    )

    # Confirm the recomputed classification counts match
    # the original benchmark summary.
    for algorithm, metrics in report["overall_metrics"].items():

        original = manifest["metrics"][algorithm]

        for field in (
            "samples",
            "true_positive",
            "true_negative",
            "false_positive",
            "false_negative"
        ):

            if metrics[field] != original[field]:
                raise ValueError(
                    f"Summary mismatch: {algorithm}/{field}"
                )

    (directory / "scenario_analysis.json").write_text(
        json.dumps(report, indent=2, allow_nan=False) + "\n"
    )

    rows = report["scenario_results"]

    with (directory / "scenario_metrics.csv").open(
        "w", newline=""
    ) as destination:

        writer = csv.DictWriter(
            destination,
            fieldnames=list(rows[0])
        )

        writer.writeheader()
        writer.writerows(rows)

    print("=" * 90)
    print("CDCAC SCENARIO-LEVEL DETECTION ANALYSIS")
    print("=" * 90)

    print(
        f"{'Scenario':35} "
        f"{'Truth':>10} "
        f"{'Detected':>12} "
        f"{'FP':>6} "
        f"{'FN':>6}"
    )

    for row in rows:

        if row["algorithm"] != "proposed_cdcac":
            continue

        truth = (
            "POSITIVE" if row["ground_truth"] else "NEGATIVE"
        )

        detected = (
            f"{row['detections']}/{row['samples']}"
        )

        print(
            f"{row['scenario']:35} "
            f"{truth:>10} "
            f"{detected:>12} "
            f"{row['false_positive']:6} "
            f"{row['false_negative']:6}"
        )

    print("\n===== PAIRED COMPARISONS =====")

    print(json.dumps(
        report["paired_comparisons"],
        indent=2
    ))

    print("\n===== FALSE POSITIVE REDUCTION =====")

    print(json.dumps(
        report["false_positive_reduction_percent"],
        indent=2
    ))

    print("\n[PASS] Benchmark record integrity verified")
    print("[PASS] Scenario-level analysis generated")
    print("[PASS] Paired comparisons generated")
    print("Reports:", directory)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
