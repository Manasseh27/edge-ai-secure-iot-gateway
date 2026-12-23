import argparse
import csv
import json
import random
import time

from copy import deepcopy
from datetime import datetime, timezone

from intelligence.cdcac.engine import CDCACEngine

from simulation.scenarios.cdcac_benchmark import (
    ROOT,
    SCENARIOS,
    load_configuration,
    generate_scenario,
    calculate_metrics
)


SWEEPS = {
    "minimum_device_risk": (
        "correlation",
        "minimum_device_risk",
        (35, 45, 50, 55, 65)
    ),

    "temporal_window_seconds": (
        "correlation",
        "temporal_window_seconds",
        (30, 45, 90, 180)
    ),

    "alert_threshold": (
        "propagation",
        "alert_threshold",
        (60, 65, 70, 75, 85)
    )
}


def generate_dataset(seed, trials):

    rng = random.Random(seed)

    return [
        generate_scenario(name, trial, rng)

        for name in SCENARIOS

        for trial in range(trials)
    ]


def build_configurations(configuration):

    variants = [{
        "parameter": "baseline",
        "value": None,
        "configuration": deepcopy(configuration)
    }]

    for parameter, sweep in SWEEPS.items():

        section, key, values = sweep

        original = configuration[section][key]

        for value in values:

            if value == original:
                continue

            modified = deepcopy(configuration)

            modified[section][key] = value

            variants.append({
                "parameter": parameter,
                "value": value,
                "configuration": modified
            })

    return variants


def evaluate_configuration(variant, dataset):

    engine = CDCACEngine(
        variant["configuration"]
    )

    records = []

    for scenario in dataset:

        started = time.perf_counter_ns()

        result = engine.correlate(
            scenario["observations"],
            scenario["communications"]
        )

        elapsed = (
            time.perf_counter_ns() - started
        ) / 1_000_000

        detected = bool(
            result["alert_candidates"]
        )

        records.append({
            "scenario": scenario["scenario"],
            "ground_truth": scenario["ground_truth"],
            "detected": detected,
            "latency_ms": elapsed
        })

    scenario_results = {}

    for name in SCENARIOS:

        selected = [
            row for row in records
            if row["scenario"] == name
        ]

        scenario_results[name] = {
            "samples": len(selected),
            "detections": sum(
                row["detected"]
                for row in selected
            ),
            "ground_truth": SCENARIOS[name]
        }

    return {
        "parameter": variant["parameter"],
        "value": variant["value"],
        "configuration": variant["configuration"],
        "metrics": calculate_metrics(records),
        "scenario_results": scenario_results
    }


def run_sensitivity(configuration, seed=73, trials=30):

    dataset = generate_dataset(seed, trials)

    variants = build_configurations(configuration)

    results = [
        evaluate_configuration(variant, dataset)
        for variant in variants
    ]

    baseline = results[0]["metrics"]

    for result in results:

        metrics = result["metrics"]

        result["relative_to_baseline"] = {
            "precision_change": (
                metrics["precision"]
                - baseline["precision"]
            ),
            "recall_change": (
                metrics["recall"]
                - baseline["recall"]
            ),
            "f1_change": (
                metrics["f1_score"]
                - baseline["f1_score"]
            ),
            "false_positive_change": (
                metrics["false_positive"]
                - baseline["false_positive"]
            ),
            "false_negative_change": (
                metrics["false_negative"]
                - baseline["false_negative"]
            )
        }

    return results


def main():

    parser = argparse.ArgumentParser(
        description="CDCAC parameter sensitivity analysis"
    )

    parser.add_argument("--seed", type=int, default=73)
    parser.add_argument("--trials", type=int, default=30)

    args = parser.parse_args()

    if not 1 <= args.trials <= 1000:
        parser.error("trials must be between 1 and 1000")

    configuration = load_configuration()

    results = run_sensitivity(
        configuration,
        args.seed,
        args.trials
    )

    output = ROOT / "runtime" / (
        "cdcac_sensitivity_"
        + datetime.now(timezone.utc).strftime(
            "%Y%m%dT%H%M%S%fZ"
        )
    )

    output.mkdir(parents=True, exist_ok=False)

    report = {
        "evaluation_type":
            "exploratory_synthetic_parameter_sensitivity",
        "seed": args.seed,
        "trials_per_scenario": args.trials,
        "configurations_tested": len(results),
        "scenario_instances": (
            len(SCENARIOS) * args.trials
        ),
        "total_evaluations": (
            len(results) * len(SCENARIOS) * args.trials
        ),
        "production_configuration_modified": False,
        "results": results,
        "limitations": [
            "Only one parameter changes at a time.",
            "The same generated dataset is used for each variant.",
            "A different seed does not create independent real-world evidence.",
            "Results are exploratory and must not justify automatic deployment.",
            "No missing sensor evidence is fabricated."
        ]
    }

    (output / "sensitivity.json").write_text(
        json.dumps(report, indent=2, allow_nan=False) + "\n"
    )

    rows = [
        {
            "parameter": result["parameter"],
            "value": result["value"],
            **result["metrics"],
            **result["relative_to_baseline"]
        }
        for result in results
    ]

    with (output / "sensitivity.csv").open(
        "w", newline=""
    ) as destination:

        writer = csv.DictWriter(
            destination,
            fieldnames=list(rows[0])
        )

        writer.writeheader()
        writer.writerows(rows)

    print("=" * 110)
    print("CDCAC PARAMETER SENSITIVITY ANALYSIS")
    print("=" * 110)

    print(
        f"{'Parameter':30} "
        f"{'Value':>8} "
        f"{'Precision':>12} "
        f"{'Recall':>12} "
        f"{'F1':>12} "
        f"{'FP':>6} "
        f"{'FN':>6}"
    )

    for result in results:

        metrics = result["metrics"]

        value = (
            "DEFAULT"
            if result["value"] is None
            else str(result["value"])
        )

        print(
            f"{result['parameter']:30} "
            f"{value:>8} "
            f"{metrics['precision']:12.4f} "
            f"{metrics['recall']:12.4f} "
            f"{metrics['f1_score']:12.4f} "
            f"{metrics['false_positive']:6} "
            f"{metrics['false_negative']:6}"
        )

    print("\nConfigurations:", len(results))
    print("Total evaluations:", report["total_evaluations"])
    print("Production configuration modified: NO")
    print("Report:", output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
