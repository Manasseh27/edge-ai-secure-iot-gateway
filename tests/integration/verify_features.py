import json
import math
import time

from datetime import datetime, timezone

from gateway.telemetry.storage import TelemetryStore
from gateway.features.schema import MODEL_FEATURES
from gateway.features.window_engine import capture_session


def main():

    print("=" * 100)
    print("EDGE AI SECURE IoT GATEWAY")
    print("LIVE BEHAVIORAL FINGERPRINT VALIDATION")
    print("=" * 100)

    store = TelemetryStore()

    try:

        db = store.connection

        session = capture_session("zeek")

        if not session:

            print("[FAIL] Zeek unavailable")
            return 1

        def count():

            return db.execute("""
                SELECT COUNT(*)
                FROM feature_vectors
                WHERE capture_session = ?
            """, (session,)).fetchone()[0]

        before = count()

        print(
            "Observing live feature generation "
            "for 25 seconds...",
            flush=True
        )

        time.sleep(25)

        after = count()

        latest = db.execute("""
            SELECT MAX(window_end)
            FROM feature_vectors
            WHERE capture_session = ?
        """, (session,)).fetchone()[0]

        if latest is None:

            print("[FAIL] No feature vectors generated")
            return 1

        rows = db.execute("""
            SELECT payload
            FROM feature_vectors
            WHERE capture_session = ?
              AND window_end = ?
            ORDER BY device_id
        """, (
            session,
            latest
        )).fetchall()

        vectors = [
            json.loads(row[0]) for row in rows
        ]

        print(f"\nLatest window: {latest}")
        print(f"Stored vectors: {before} -> {after}")

        print("\n===== LIVE DEVICE FINGERPRINTS =====")

        print(
            f"{'Device':<10}"
            f"{'TX Bytes':>12}"
            f"{'RX Bytes':>12}"
            f"{'Packets':>10}"
            f"{'Pkt/s':>10}"
            f"{'Peers':>8}"
            f"{'HTTP':>8}"
            f"{'Quality':>22}"
        )

        for vector in vectors:

            print(
                f"{vector['device_id']:<10}"
                f"{vector['tx_bytes']:>12}"
                f"{vector['rx_bytes']:>12}"
                f"{vector['total_packets']:>10}"
                f"{vector['packets_per_second']:>10.2f}"
                f"{vector['unique_peers']:>8}"
                f"{vector['http_requests']:>8}"
                f"{vector['quality_status']:>22}"
            )

        window_time = datetime.fromisoformat(
            latest.replace("Z", "+00:00")
        )

        age = (
            datetime.now(timezone.utc) - window_time
        ).total_seconds()

        checks = {

            "Feature vectors increasing":
                after > before,

            "All five devices represented":
                {
                    vector["device_id"]
                    for vector in vectors
                } == {
                    "IOT-001",
                    "IOT-002",
                    "IOT-003",
                    "IOT-004",
                    "IOT-005"
                },

            "Consistent 60-second windows":
                all(
                    vector["window_seconds"] == 60
                    for vector in vectors
                ),

            "Finite numerical model features":
                all(
                    math.isfinite(float(vector[name]))
                    for vector in vectors
                    for name in MODEL_FEATURES
                ),

            "Positive observed traffic":
                any(
                    vector["total_bytes"] > 0
                    for vector in vectors
                ),

            "Traffic arithmetic consistent":
                all(
                    vector["total_bytes"]
                    == vector["tx_bytes"]
                    + vector["rx_bytes"]
                    and vector["total_packets"]
                    == vector["tx_packets"]
                    + vector["rx_packets"]
                    for vector in vectors
                ),

            "Training quality gate enforced":
                all(
                    not vector["training_eligible"]
                    for vector in vectors
                ),

            "Capture session unchanged":
                capture_session("zeek") == session,

            "Feature window reasonably fresh":
                0 <= age <= 30
        }

        print("\n===== VALIDATION RESULTS =====")

        for name, result in checks.items():

            print(
                f"[{'PASS' if result else 'FAIL'}] {name}"
            )

        print(f"\nFeature window age: {age:.2f} seconds")

        print("=" * 100)

        print(
            f"Feature engine checks: "
            f"{sum(checks.values())}/{len(checks)}"
        )

        return 0 if all(checks.values()) else 1

    finally:

        store.close()


if __name__ == "__main__":

    raise SystemExit(main())
