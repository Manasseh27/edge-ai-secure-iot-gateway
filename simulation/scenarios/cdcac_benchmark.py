import argparse
import csv
import json
import random
import statistics
import time

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from intelligence.cdcac.engine import CDCACEngine
from intelligence.cdcac.schema import (
    RiskObservation,
    CommunicationEvidence
)


ROOT = Path(__file__).resolve().parents[2]

BASE_TIME = datetime(
    2026, 1, 1,
    tzinfo=timezone.utc
)

SCENARIOS = {
    "normal_behavior": False,
    "unrelated_device_risks": False,
    "unqualified_communication": False,
    "benign_qualified_coincidence": False,
    "incorrect_direction": False,
    "valid_multi_device_chain": True,
    "incomplete_sensor_visibility": True,
    "low_risk_activity": True,
    "slow_propagation": True
}


def timestamp(seconds):

    return (
        BASE_TIME + timedelta(seconds=seconds)
    ).isoformat().replace("+00:00", "Z")


def load_configuration():

    return yaml.safe_load(
        (ROOT / "config/cdcac.yaml").read_text()
    )["cdcac"]


def generate_scenario(name, trial, rng):

    if name not in SCENARIOS:
        raise ValueError("Unknown benchmark scenario")

    session = f"benchmark-{name}-{trial}"

    start = rng.randint(0, 100000)

    gap = (
        rng.uniform(36, 40)
        if name == "slow_propagation"
        else rng.uniform(7, 12)
    )

    times = [
        start,
        start + gap,
        start + 2 * gap
    ]

    devices = [
        "IOT-005",
        "IOT-001",
        "IOT-003"
    ]

    scores = [
        rng.uniform(65, 95)
        for _ in devices
    ]

    if name == "normal_behavior":

        scores = [
            rng.uniform(0, 30)
            for _ in devices
        ]

    if name == "low_risk_activity":
        scores[1] = rng.uniform(35, 45)

    observations = [
        RiskObservation(
            observation_id=f"{session}-obs-{index}",
            device_id=device,
            timestamp=timestamp(times[index]),
            risk_score=scores[index],
            capture_session=session
        )
        for index, device in enumerate(devices)
    ]

    # Add unrelated device observations.
    for index, device in enumerate(
        ("IOT-002", "IOT-004")
    ):

        score = rng.uniform(
            0,
            30 if name == "normal_behavior" else 85
        )

        observations.append(
            RiskObservation(
                observation_id=f"{session}-noise-{index}",
                device_id=device,
                timestamp=timestamp(
                    start + rng.uniform(0, 2 * gap)
                ),
                risk_score=score,
                capture_session=session
            )
        )

    communications = []

    if name not in (
        "normal_behavior",
        "unrelated_device_risks"
    ):

        for index in range(2):

            source = devices[index + 1]
            destination = devices[index]

            if name == "incorrect_direction":
                source, destination = destination, source

            communications.append(
                CommunicationEvidence(
                    evidence_id=f"{session}-flow-{index}",
                    source_device=source,
                    destination_device=destination,
                    timestamp=timestamp(
                        (times[index] + times[index + 1]) / 2
                    ),
                    protocol="tcp",
                    capture_session=session,
                    protocol_evidence=(
                        name != "unqualified_communication"
                    )
                )
            )

    if name == "incomplete_sensor_visibility":
        communications = communications[:1]

    return {
        "scenario": name,
        "trial": trial,
        "ground_truth": SCENARIOS[name],
        "observations": observations,
        "communications": communications
    }


def build_algorithms(configuration):

    algorithms = {}

    threshold = configuration[
        "correlation"
    ]["minimum_device_risk"]

    def individual_risk(observations, communications):

        return any(
            observation.risk_score > threshold
            for observation in observations
        )

    algorithms["individual_risk"] = individual_risk

    variants = {
        "temporal_only": (False, False),
        "communication_aware": (True, False),
        "proposed_cdcac": (True, True)
    }

    def detector(engine):

        def detect(observations, communications):

            result = engine.correlate(
                observations,
                communications
            )

            return bool(result["alert_candidates"])

        return detect

    for name, requirements in variants.items():

        config = deepcopy(configuration)

        config["correlation"][
            "require_communication_evidence"
        ] = requirements[0]

        config["correlation"][
            "require_protocol_evidence"
        ] = requirements[1]

        algorithms[name] = detector(
            CDCACEngine(config)
        )

    return algorithms


def safe_divide(numerator, denominator):

    return (
        numerator / denominator
        if denominator else 0.0
    )


def percentile(values, percent):

    ordered = sorted(values)

    if not ordered:
        return 0.0

    position = (len(ordered) - 1) * percent / 100

    low = int(position)
    high = min(low + 1, len(ordered) - 1)

    fraction = position - low

    return (
        ordered[low]
        + (ordered[high] - ordered[low]) * fraction
    )


def calculate_metrics(records):

    tp = sum(
        row["ground_truth"] and row["detected"]
        for row in records
    )

    tn = sum(
        not row["ground_truth"] and not row["detected"]
        for row in records
    )

    fp = sum(
        not row["ground_truth"] and row["detected"]
        for row in records
    )

    fn = sum(
        row["ground_truth"] and not row["detected"]
        for row in records
    )

    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)

    latencies = [
        row["latency_ms"]
        for row in records
    ]

    return {
        "samples": len(records),
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "accuracy": safe_divide(
            tp + tn, tp + tn + fp + fn
        ),
        "precision": precision,
        "recall": recall,
        "f1_score": safe_divide(
            2 * precision * recall,
            precision + recall
        ),
        "specificity": safe_divide(tn, tn + fp),
        "false_positive_rate": safe_divide(fp, fp + tn),
        "false_negative_rate": safe_divide(fn, fn + tp),
        "mean_latency_ms": (
            statistics.mean(latencies) if latencies else 0
        ),
        "median_latency_ms": (
            statistics.median(latencies) if latencies else 0
        ),
        "p95_latency_ms": percentile(latencies, 95),
        "p99_latency_ms": percentile(latencies, 99),
        "maximum_latency_ms": max(latencies, default=0)
    }


def run_benchmark(configuration, seed=42, trials=30):

    rng = random.Random(seed)

    algorithms = build_algorithms(configuration)

    records = []

    for name in SCENARIOS:

        for trial in range(trials):

            scenario = generate_scenario(
                name, trial, rng
            )

            # Randomize algorithm execution order to reduce
            # systematic measurement-order effects.
            order = list(algorithms)
            rng.shuffle(order)

            for algorithm in order:

                started = time.perf_counter_ns()

                detected = algorithms[algorithm](
                    scenario["observations"],
                    scenario["communications"]
                )

                elapsed_ms = (
                    time.perf_counter_ns() - started
                ) / 1_000_000

                records.append({
                    "algorithm": algorithm,
                    "scenario": name,
                    "trial": trial,
                    "ground_truth": scenario["ground_truth"],
                    "detected": detected,
                    "correct": (
                        detected == scenario["ground_truth"]
                    ),
                    "observation_count": len(
                        scenario["observations"]
                    ),
                    "communication_count": len(
                        scenario["communications"]
                    ),
                    "latency_ms": elapsed_ms
                })

    metrics = {
        algorithm: calculate_metrics([
            row for row in records
            if row["algorithm"] == algorithm
        ])
        for algorithm in algorithms
    }

    return records, metrics


def main():

    parser = argparse.ArgumentParser(
        description="Comparative CDCAC synthetic benchmark"
    )

    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--trials", type=int, default=30)

    args = parser.parse_args()

    if not 1 <= args.trials <= 1000:
        parser.error("trials must be between 1 and 1000")

    configuration = load_configuration()

    records, metrics = run_benchmark(
        configuration,
        args.seed,
        args.trials
    )

    output = ROOT / "runtime" / (
        "cdcac_benchmark_"
        + datetime.now(timezone.utc).strftime(
            "%Y%m%dT%H%M%S%fZ"
        )
    )

    output.mkdir(parents=True, exist_ok=False)

    report = {
        "evaluation_type": "controlled_synthetic_benchmark",
        "seed": args.seed,
        "trials_per_scenario": args.trials,
        "scenario_types": len(SCENARIOS),
        "scenario_instances": (
            len(SCENARIOS) * args.trials
        ),
        "algorithm_evaluations": len(records),
        "configuration": configuration,
        "metrics": metrics,
        "limitations": [
            "Synthetic scenario labels are assigned by design.",
            "Results do not represent real-world detection accuracy.",
            "Latency measures detector execution only.",
            "No production telemetry records were modified."
        ]
    }

    (output / "summary.json").write_text(
        json.dumps(report, indent=2, allow_nan=False) + "\n"
    )

    with (output / "predictions.csv").open(
        "w", newline=""
    ) as destination:

        writer = csv.DictWriter(
            destination,
            fieldnames=list(records[0])
        )

        writer.writeheader()
        writer.writerows(records)

    print("=" * 100)
    print("EDGE AI SECURE IOT GATEWAY")
    print("COMPARATIVE CDCAC BENCHMARK")
    print("=" * 100)

    print(
        f"{'Algorithm':25} "
        f"{'Precision':>10} "
        f"{'Recall':>10} "
        f"{'F1':>10} "
        f"{'FP':>5} "
        f"{'FN':>5} "
        f"{'P95 ms':>10}"
    )

    for algorithm, result in metrics.items():

        print(
            f"{algorithm:25} "
            f"{result['precision']:10.4f} "
            f"{result['recall']:10.4f} "
            f"{result['f1_score']:10.4f} "
            f"{result['false_positive']:5} "
            f"{result['false_negative']:5} "
            f"{result['p95_latency_ms']:10.4f}"
        )

    print("\nScenario instances:", report["scenario_instances"])
    print("Algorithm evaluations:", len(records))
    print("Evaluation type: SYNTHETIC")
    print("Reports:", output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
