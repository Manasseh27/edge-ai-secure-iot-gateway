import argparse
import json
import sqlite3

from collections import Counter
from datetime import datetime, timedelta, timezone

import numpy as np

from gateway.telemetry.storage import DEFAULT_DATABASE

from gateway.features.window_engine import (
    capture_session,
    utc_string
)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--minutes",
        type=int,
        default=10
    )

    args = parser.parse_args()

    if args.minutes <= 0:
        raise ValueError("Minutes must be positive")

    session = capture_session("zeek")

    if not session:
        raise RuntimeError("No active Zeek capture session")

    cutoff = utc_string(
        datetime.now(timezone.utc)
        - timedelta(minutes=args.minutes)
    )

    connection = sqlite3.connect(
        DEFAULT_DATABASE.resolve().as_uri() + "?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row

    try:

        rows = connection.execute("""
            SELECT *
            FROM inference_results

            WHERE capture_session = ?
              AND window_end >= ?

            ORDER BY window_end, device_id

        """, (
            session,
            cutoff
        )).fetchall()

    finally:

        connection.close()

    print("=" * 85)
    print("EDGE AI SECURE IoT GATEWAY")
    print("LIVE INTELLIGENCE ANALYTICS")
    print("=" * 85)

    print("Capture session:", session)
    print("Observation period:", args.minutes, "minutes")

    if not rows:

        print("[INFO] No inference observations available")

        return 1

    versions = {
        (
            row["model_version"],
            row["model_manifest_sha256"]
        )
        for row in rows
    }

    if len(versions) != 1:

        raise RuntimeError(
            "Multiple model versions in observation period"
        )

    print("Model version:", rows[0]["model_version"])

    devices = {}

    latencies = []

    anomaly_evidence = []

    for row in rows:

        device_id = row["device_id"]

        device = devices.setdefault(
            device_id,
            {
                "scored": 0,
                "skipped": 0,
                "anomalies": 0,
                "statistical": 0,
                "invariants": 0,
                "percentiles": [],
                "features": Counter()
            }
        )

        result = json.loads(row["payload"])

        intelligence = result["intelligence"]

        if intelligence is None:

            device["skipped"] += 1

            continue

        device["scored"] += 1

        latencies.append(
            row["inference_latency_ms"]
        )

        device["percentiles"].append(
            intelligence["ensemble_percentile"]
        )

        if intelligence["statistical_anomaly"]:
            device["statistical"] += 1

        if intelligence["invariant_anomaly"]:
            device["invariants"] += 1

        if intelligence["anomaly_detected"]:

            device["anomalies"] += 1

            for explanation in intelligence[
                "reconstruction_explanations"
            ]:

                device["features"][
                    explanation["feature"]
                ] += 1

            anomaly_evidence.append({
                "device_id": device_id,
                "window_end": row["window_end"],
                "ensemble_percentile": (
                    intelligence["ensemble_percentile"]
                ),
                "model_percentiles": (
                    intelligence["model_percentiles"]
                ),
                "statistical_anomaly": (
                    intelligence["statistical_anomaly"]
                ),
                "invariant_anomaly": (
                    intelligence["invariant_anomaly"]
                ),
                "invariant_details": (
                    intelligence["invariant_details"]
                ),
                "reconstruction_explanations": (
                    intelligence["reconstruction_explanations"]
                ),
                "ids_alerts": result["ids_alerts"]
            })

    print("\n===== DEVICE INTELLIGENCE =====")

    print(
        f"{'Device':<12}"
        f"{'Scored':>8}"
        f"{'Skipped':>9}"
        f"{'Anomaly':>9}"
        f"{'Flag %':>10}"
        f"{'Mean %ile':>12}"
    )

    for device_id, data in sorted(devices.items()):

        count = data["scored"]

        rate = (
            data["anomalies"] / count * 100
            if count else 0
        )

        mean = (
            np.mean(data["percentiles"])
            if count else 0
        )

        rate_text = f"{rate:.2f}" if count else "N/A"

        mean_text = f"{mean:.2f}" if count else "N/A"

        print(
            f"{device_id:<12}"
            f"{count:>8}"
            f"{data['skipped']:>9}"
            f"{data['anomalies']:>9}"
            f"{rate_text:>10}"
            f"{mean_text:>12}"
        )

    print("\n===== INFERENCE PERFORMANCE =====")

    if latencies:

        print("Scored observations:", len(latencies))

        print(
            "Mean latency:",
            round(float(np.mean(latencies)), 3),
            "ms"
        )

        print(
            "Median latency:",
            round(float(np.median(latencies)), 3),
            "ms"
        )

        print(
            "P95 latency:",
            round(float(np.percentile(latencies, 95)), 3),
            "ms"
        )

        print(
            "Maximum latency:",
            round(float(np.max(latencies)), 3),
            "ms"
        )

    print("\n===== ANOMALY FEATURE SUMMARY =====")

    for device_id, data in sorted(devices.items()):

        print(
            device_id,
            dict(data["features"].most_common(5))
        )

    print("\n===== RECENT ANOMALY EVIDENCE =====")

    for evidence in anomaly_evidence[-5:]:

        print(json.dumps(evidence, indent=2))

    print("\n[PASS] Intelligence analytics complete")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
