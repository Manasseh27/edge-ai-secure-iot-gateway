import json
import time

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

SESSION = "controlled-synthetic-evaluation"


def timestamp(seconds):

    return (
        BASE_TIME + timedelta(seconds=seconds)
    ).isoformat()


def observation(
    device,
    seconds,
    risk=80,
    session=SESSION
):

    return RiskObservation(
        observation_id=f"{session}-{device}-{seconds}",
        device_id=device,
        timestamp=timestamp(seconds),
        risk_score=risk,
        capture_session=session
    )


def communication(
    source,
    destination,
    seconds,
    qualified=True,
    session=SESSION
):

    return CommunicationEvidence(
        evidence_id=(
            f"{session}-{source}-{destination}-{seconds}"
        ),
        source_device=source,
        destination_device=destination,
        timestamp=timestamp(seconds),
        protocol="tcp",
        capture_session=session,
        protocol_evidence=qualified
    )


def chain_scenario(depth):

    devices = [
        f"IOT-{index:03d}"
        for index in range(1, depth + 1)
    ]

    observations = [
        observation(device, index * 20)
        for index, device in enumerate(devices)
    ]

    communications = [
        communication(
            devices[index + 1],
            devices[index],
            index * 20 + 10
        )
        for index in range(depth - 1)
    ]

    return observations, communications


def build_scenarios():

    observations3, communications3 = chain_scenario(3)

    observations4, communications4 = chain_scenario(4)

    observations5, communications5 = chain_scenario(5)

    return [
        {
            "name": "Normal network behavior",
            "expected_alert": False,
            "observations": [
                observation(
                    f"IOT-{index:03d}",
                    index * 10,
                    risk=10
                )
                for index in range(1, 6)
            ],
            "communications": []
        },
        {
            "name": "Single suspicious device",
            "expected_alert": False,
            "observations": [
                observation("IOT-001", 0)
            ],
            "communications": []
        },
        {
            "name": "Unrelated suspicious devices",
            "expected_alert": False,
            "observations": observations3,
            "communications": []
        },
        {
            "name": "Unqualified protocol evidence",
            "expected_alert": False,
            "observations": observations3,
            "communications": [
                communication(
                    "IOT-002", "IOT-001", 10,
                    qualified=False
                ),
                communication(
                    "IOT-003", "IOT-002", 30,
                    qualified=False
                )
            ]
        },
        {
            "name": "Temporal window exceeded",
            "expected_alert": False,
            "observations": [
                observation("IOT-001", 0),
                observation("IOT-002", 100),
                observation("IOT-003", 200)
            ],
            "communications": [
                communication(
                    "IOT-002", "IOT-001", 50
                ),
                communication(
                    "IOT-003", "IOT-002", 150
                )
            ]
        },
        {
            "name": "Cross-session evidence",
            "expected_alert": False,
            "observations": observations3,
            "communications": [
                communication(
                    "IOT-002", "IOT-001", 10,
                    session="unrelated-session"
                ),
                communication(
                    "IOT-003", "IOT-002", 30,
                    session="unrelated-session"
                )
            ]
        },
        {
            "name": "Incorrect communication direction",
            "expected_alert": False,
            "observations": observations3,
            "communications": [
                communication(
                    "IOT-001", "IOT-002", 10
                ),
                communication(
                    "IOT-002", "IOT-003", 30
                )
            ]
        },
        {
            "name": "Two-device relationship",
            "expected_alert": False,
            "observations": observations3[:2],
            "communications": communications3[:1]
        },
        {
            "name": "Valid three-device chain",
            "expected_alert": True,
            "observations": observations3,
            "communications": communications3
        },
        {
            "name": "Valid four-device chain",
            "expected_alert": True,
            "observations": observations4,
            "communications": communications4
        },
        {
            "name": "Valid five-device chain",
            "expected_alert": True,
            "observations": observations5,
            "communications": communications5
        },
        {
            "name": "Repeated device observations",
            "expected_alert": False,
            "observations": [
                observation("IOT-001", 0),
                observation("IOT-002", 20),
                observation("IOT-001", 40)
            ],
            "communications": [
                communication(
                    "IOT-002", "IOT-001", 10
                ),
                communication(
                    "IOT-001", "IOT-002", 30
                )
            ]
        }
    ]


def evaluate(engine, scenarios):

    results = []

    for scenario in scenarios:

        started = time.perf_counter_ns()

        result = engine.correlate(
            scenario["observations"],
            scenario["communications"]
        )

        latency = (
            time.perf_counter_ns() - started
        ) / 1_000_000

        predicted = bool(
            result["alert_candidates"]
        )

        expected = scenario["expected_alert"]

        strongest = (
            result["chains"][0].to_dict()
            if result["chains"]
            else None
        )

        results.append({
            "scenario": scenario["name"],
            "expected_alert": expected,
            "predicted_alert": predicted,
            "passed": predicted == expected,
            "node_count": result["node_count"],
            "edge_count": result["edge_count"],
            "chain_count": len(result["chains"]),
            "alert_candidate_count": len(
                result["alert_candidates"]
            ),
            "execution_ms": round(latency, 4),
            "strongest_chain": strongest
        })

    return results


def summarize(results):

    tp = sum(
        row["expected_alert"]
        and row["predicted_alert"]
        for row in results
    )

    tn = sum(
        not row["expected_alert"]
        and not row["predicted_alert"]
        for row in results
    )

    fp = sum(
        not row["expected_alert"]
        and row["predicted_alert"]
        for row in results
    )

    fn = sum(
        row["expected_alert"]
        and not row["predicted_alert"]
        for row in results
    )

    return {
        "total_scenarios": len(results),
        "passed": sum(
            row["passed"] for row in results
        ),
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "scenario_pass_rate": round(
            (tp + tn) / len(results) * 100,
            2
        ),
        "mean_execution_ms": round(
            sum(
                row["execution_ms"]
                for row in results
            ) / len(results),
            4
        )
    }


def main():

    configuration = yaml.safe_load(
        (ROOT / "config/cdcac.yaml").read_text()
    )["cdcac"]

    engine = CDCACEngine(configuration)

    results = evaluate(
        engine,
        build_scenarios()
    )

    summary = summarize(results)

    report = {
        "project": "Edge AI Secure IoT Gateway",
        "evaluation_type": "synthetic_algorithm_scenarios",
        "algorithm_version": configuration[
            "algorithm_version"
        ],
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "summary": summary,
        "results": results,
        "limitations": [
            "Synthetic scenario evaluation only",
            "Not a real-world detection accuracy estimate",
            "No live database modifications",
            "No automated containment"
        ]
    }

    print("=" * 100)
    print("EDGE AI SECURE IoT GATEWAY")
    print("CDCAC CONTROLLED ALGORITHM EVALUATION")
    print("=" * 100)

    print(
        f"{'Scenario':40}"
        f"{'Expected':>10}"
        f"{'Actual':>10}"
        f"{'Chains':>10}"
        f"{'Result':>10}"
    )

    print("-" * 100)

    for row in results:

        expected = (
            "ALERT" if row["expected_alert"]
            else "NONE"
        )

        actual = (
            "ALERT" if row["predicted_alert"]
            else "NONE"
        )

        status = (
            "PASS" if row["passed"]
            else "FAIL"
        )

        print(
            f"{row['scenario']:40}"
            f"{expected:>10}"
            f"{actual:>10}"
            f"{row['chain_count']:>10}"
            f"{status:>10}"
        )

    print("\n===== EVALUATION SUMMARY =====")

    print(json.dumps(summary, indent=2))

    output = (
        ROOT / "documentation/reports"
        / "cdcac_synthetic_evaluation.json"
    )

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output.write_text(
        json.dumps(report, indent=2) + "\n"
    )

    print("\nReport saved:", output)

    print("\nEvaluation type: SYNTHETIC")

    print("Automatic quarantine: DISABLED")

    if summary["passed"] != summary["total_scenarios"]:

        raise SystemExit(1)


if __name__ == "__main__":

    main()
