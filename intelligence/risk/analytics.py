import json
import sqlite3

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from gateway.telemetry.storage import DEFAULT_DATABASE

from gateway.telemetry.registry import DeviceRegistry

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.training.baseline_boundary import (
    parse_timestamp
)

from intelligence.training.dataset_builder import (
    sha256_file
)


ROOT = Path(__file__).resolve().parents[2]


def main():

    configuration = yaml.safe_load(
        (ROOT / "config/risk.yaml").read_text()
    )["risk"]

    intelligence_config = yaml.safe_load(
        (ROOT / "config/intelligence.yaml").read_text()
    )["intelligence"]

    version = intelligence_config["model_version"]

    manifest_hash = sha256_file(
        ROOT
        / intelligence_config["storage"]["directory"]
        / f"ensemble-v{version}"
        / "manifest.json"
    )

    session = capture_session("zeek")

    now = datetime.now(timezone.utc)

    maximum_age = configuration[
        "processing"
    ]["maximum_observation_age_seconds"]

    inventory = yaml.safe_load(
        (ROOT / "config/devices.yaml").read_text()
    )["devices"]

    connection = sqlite3.connect(
        DEFAULT_DATABASE.resolve().as_uri() + "?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row

    try:

        quality = connection.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (session,)).fetchone()

        validated = bool(
            quality and quality[0] == "validated"
        )

        rows = connection.execute("""
            SELECT *
            FROM risk_results

            WHERE capture_session = ?

              AND model_version = ?

              AND model_manifest_sha256 = ?

              AND policy_version = ?

              AND window_end >= ?

            ORDER BY window_end, device_id

        """, (
            session,
            version,
            manifest_hash,
            configuration["policy_version"],
            utc_string(
                now - timedelta(minutes=10)
            )
        )).fetchall()

    finally:

        connection.close()

    latest = {}

    historical_levels = Counter()

    for row in rows:

        result = json.loads(row["payload"])

        latest[result["device_id"]] = result

        historical_levels[result["risk_level"]] += 1

    print("=" * 90)
    print("EDGE AI SECURE IoT GATEWAY")
    print("LIVE DEVICE SECURITY RISK REPORT")
    print("=" * 90)

    print("Capture session:", session)
    print("Validated capture:", validated)
    print("Risk policy:", configuration["policy_version"])
    print("Model version:", version)
    print("Stored assessments:", len(rows))
    print("Automatic quarantine: DISABLED")

    print("\n===== CURRENT DEVICE RISK =====")

    print(
        f"{'Device':<12}"
        f"{'Name':<24}"
        f"{'Score':>8}"
        f"{'Level':>14}"
        f"{'Streak':>9}"
        f"{'Age(s)':>10}"
    )

    current_levels = Counter()

    current_candidates = 0

    current_results = []

    for device in inventory:

        device_id = device["id"]

        name = device["name"]

        result = latest.get(device_id)

        age = None

        if result:

            age = (
                now - parse_timestamp(
                    result["window_end"]
                )
            ).total_seconds()

        if (
            not validated
            or result is None
            or age is None
            or not 0 <= age <= maximum_age
        ):

            score_text = "N/A"

            level = "unknown"

            streak = 0

        else:

            score = result["risk_score"]

            score_text = (
                f"{score:.2f}"
                if score is not None
                else "N/A"
            )

            level = result["risk_level"]

            streak = result[
                "consecutive_anomalous_windows"
            ]

            current_candidates += int(
                result["containment_candidate"]
            )

            current_results.append(result)

        current_levels[level] += 1

        age_text = (
            f"{age:.1f}"
            if age is not None
            else "N/A"
        )

        print(
            f"{device_id:<12}"
            f"{name:<24}"
            f"{score_text:>8}"
            f"{level.upper():>14}"
            f"{streak:>9}"
            f"{age_text:>10}"
        )

    print("\n===== CURRENT SECURITY SUMMARY =====")

    for level in (
        "normal",
        "elevated",
        "suspicious",
        "high",
        "critical",
        "unknown"
    ):

        print(
            f"{level.upper():<14}",
            current_levels[level]
        )

    print(
        "Containment candidates:",
        current_candidates
    )

    print(
        "Historical assessment distribution:",
        dict(historical_levels)
    )

    print("\n===== EXPLAINABLE RISK EVIDENCE =====")

    for result in current_results:

        print(json.dumps({
            "device_id": result["device_id"],
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "contributions": result["contributions"],
            "reasons": result["reasons"],
            "ensemble_percentile": result[
                "evidence"
            ]["ensemble_percentile"],
            "ids_alerts": result[
                "evidence"
            ]["ids_alerts"],
            "containment_candidate": result[
                "containment_candidate"
            ]
        }, indent=2))

    print("\n[PASS] Risk intelligence report generated")


if __name__ == "__main__":

    main()
