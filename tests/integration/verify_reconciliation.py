import json
import time

from collections import defaultdict
from pathlib import Path

from gateway.telemetry.storage import TelemetryStore
from gateway.features.accounting import COUNTERS
from gateway.features.window_engine import capture_session


ROOT = Path(__file__).resolve().parents[2]


def main():

    cutoff = (
        ROOT / "runtime/accounting_fix_timestamp.txt"
    ).read_text().strip()

    print("=" * 80)
    print("EDGE AI SECURE IoT GATEWAY")
    print("LIVE SHORT-FLOW RECONCILIATION VALIDATION")
    print("=" * 80)

    print(f"Correction deployed: {cutoff}")

    session = capture_session("zeek")

    if not session:

        print("[FAIL] Zeek session unavailable")
        return 1

    print(
        "Collecting corrected observations for 75 seconds...",
        flush=True
    )

    time.sleep(75)

    store = TelemetryStore()

    try:

        db = store.connection

        rows = db.execute("""
            SELECT flow_id, source_device, payload
            FROM events
            WHERE sensor = 'zeek'
              AND session_id = ?
              AND event_type = 'flow_end'
              AND protocol = 'tcp'
              AND timestamp >= ?
              AND source_device IN (
                  'IOT-002',
                  'IOT-003',
                  'IOT-004'
              )
        """, (
            session,
            cutoff
        )).fetchall()

        statistics = defaultdict(
            lambda: {
                "flows": 0,
                "matched": 0,
                "raw_packets": 0,
                "accounted_packets": 0,
                "raw_bytes": 0,
                "accounted_bytes": 0
            }
        )

        mismatches = []

        for row in rows:

            event = json.loads(row["payload"])
            metrics = event.get("metrics") or {}

            duration = metrics.get("duration")

            if (
                type(duration) not in (int, float)
                or not 0 <= duration <= 5
            ):

                continue

            if any(
                type(metrics.get(name)) is not int
                or metrics[name] < 0
                for name in COUNTERS
            ):

                continue

            accounted = db.execute("""
                SELECT
                    COALESCE(SUM(orig_pkts), 0),
                    COALESCE(SUM(resp_pkts), 0),
                    COALESCE(SUM(orig_ip_bytes), 0),
                    COALESCE(SUM(resp_ip_bytes), 0)
                FROM traffic_deltas
                WHERE session_id = ?
                  AND flow_id = ?
            """, (
                session,
                row["flow_id"]
            )).fetchone()

            expected = tuple(
                metrics[name] for name in COUNTERS
            )

            actual = tuple(accounted)

            stats = statistics[row["source_device"]]

            stats["flows"] += 1
            stats["matched"] += int(expected == actual)

            stats["raw_packets"] += sum(expected[:2])
            stats["accounted_packets"] += sum(actual[:2])

            stats["raw_bytes"] += sum(expected[2:])
            stats["accounted_bytes"] += sum(actual[2:])

            if expected != actual:

                mismatches.append({
                    "flow": row["flow_id"],
                    "expected": expected,
                    "actual": actual
                })

        print("\n===== PER-DEVICE RECONCILIATION =====")

        for device, stats in sorted(statistics.items()):

            print(f"\n{device}")

            for name, value in stats.items():

                print(f"  {name}: {value}")

        total = sum(
            stats["flows"]
            for stats in statistics.values()
        )

        matched = sum(
            stats["matched"]
            for stats in statistics.values()
        )

        coverage = {
            "IOT-002",
            "IOT-003",
            "IOT-004"
        }.issubset(statistics)

        print("\n===== FINAL RESULTS =====")

        print(f"Completed short TCP flows: {total}")
        print(f"Exactly reconciled flows: {matched}")

        print(
            "All three TCP devices represented:",
            coverage
        )

        print(
            "Reconciliation accuracy:",
            f"{100 * matched / total:.2f}%"
            if total else "Unavailable"
        )

        if mismatches:

            print("\nFirst five mismatches:")

            for mismatch in mismatches[:5]:

                print(mismatch)

        passed = (
            total > 0
            and matched == total
            and coverage
            and capture_session("zeek") == session
        )

        print("=" * 80)

        print(
            "[PASS] Short-flow accounting reconciled"
            if passed else
            "[FAIL] Reconciliation incomplete"
        )

        return 0 if passed else 1

    finally:

        store.close()


if __name__ == "__main__":

    raise SystemExit(main())
