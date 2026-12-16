import subprocess
import time

from gateway.telemetry.storage import TelemetryStore


OBSERVATION_SECONDS = 30

SERVICES = (
    "edge-gateway-zeek.service",
    "edge-gateway-suricata.service",
    "edge-gateway-ingestion.service",
    "edge-gateway-accounting.service"
)


def service_active(unit):

    return subprocess.run(
        ["systemctl", "is-active", "--quiet", unit],
        timeout=10
    ).returncode == 0


def current_session():

    return subprocess.check_output(
        [
            "systemctl",
            "show",
            "edge-gateway-zeek.service",
            "--property=InvocationID",
            "--value"
        ],
        text=True,
        timeout=10
    ).strip()


def snapshot(db, session):

    events = db.execute("""
        SELECT COUNT(*)
        FROM events
        WHERE sensor = 'zeek'
          AND session_id = ?
          AND event_type IN (
              'flow_update',
              'flow_end'
          )
    """, (session,)).fetchone()[0]

    traffic = db.execute("""
        SELECT
            COUNT(*) AS observations,
            COALESCE(
                SUM(orig_pkts + resp_pkts), 0
            ) AS packets,
            COALESCE(
                SUM(orig_ip_bytes + resp_ip_bytes), 0
            ) AS ip_bytes
        FROM traffic_deltas
        WHERE session_id = ?
    """, (session,)).fetchone()

    checkpoint = db.execute("""
        SELECT last_rowid
        FROM accounting_checkpoint
        WHERE id = 1
    """).fetchone()[0]

    return {
        "validated_flow_events": events,
        "traffic_deltas": traffic["observations"],
        "accounted_packets": traffic["packets"],
        "accounted_ip_bytes": traffic["ip_bytes"],
        "accounting_checkpoint": checkpoint
    }


def main():

    print("=" * 75)
    print("EDGE AI SECURE IoT GATEWAY")
    print("END-TO-END TELEMETRY PIPELINE VALIDATION")
    print("=" * 75)

    checks = {}

    for service in SERVICES:

        checks[service] = service_active(service)

    if not all(checks.values()):

        for name, result in checks.items():

            print(
                f"[{'PASS' if result else 'FAIL'}] {name}"
            )

        return 1

    store = TelemetryStore()

    try:

        db = store.connection

        session = current_session()

        quality = db.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (session,)).fetchone()

        checks["Capture session validated"] = (
            quality is not None
            and quality[0] == "validated"
        )

        if not checks["Capture session validated"]:

            print("[FAIL] Active session is not validated")
            return 1

        before = snapshot(db, session)

        print(
            f"Observing live pipeline for "
            f"{OBSERVATION_SECONDS} seconds...",
            flush=True
        )

        time.sleep(OBSERVATION_SECONDS)

        after = snapshot(db, session)

        print("\n===== LIVE PROGRESSION =====")

        for name in before:

            growth = after[name] - before[name]

            checks[f"{name} increasing"] = growth > 0

            print(
                f"{name:<28} "
                f"{before[name]:>10} -> "
                f"{after[name]:<10} "
                f"Growth={growth}"
            )

        checks["Capture session unchanged"] = (
            current_session() == session
        )

        checks["Workers remain active"] = all(
            service_active(service)
            for service in SERVICES
        )

        print("\n===== PER-DEVICE ACCOUNTING =====")

        rows = db.execute("""
            SELECT
                device_id,
                SUM(sent) AS tx,
                SUM(received) AS rx
            FROM (
                SELECT
                    source_device AS device_id,
                    orig_ip_bytes AS sent,
                    resp_ip_bytes AS received
                FROM traffic_deltas
                WHERE session_id = ?

                UNION ALL

                SELECT
                    destination_device AS device_id,
                    resp_ip_bytes AS sent,
                    orig_ip_bytes AS received
                FROM traffic_deltas
                WHERE session_id = ?
            )
            WHERE device_id IS NOT NULL
            GROUP BY device_id
            ORDER BY device_id
        """, (session, session)).fetchall()

        for row in rows:

            print(
                f"{row['device_id']}: "
                f"TX={row['tx']} bytes | "
                f"RX={row['rx']} bytes"
            )

        print("\n===== VALIDATION RESULTS =====")

        for name, result in checks.items():

            print(
                f"[{'PASS' if result else 'FAIL'}] {name}"
            )

        print("=" * 75)

        print(
            f"Pipeline checks: "
            f"{sum(checks.values())}/{len(checks)}"
        )

        return 0 if all(checks.values()) else 1

    finally:

        store.close()


if __name__ == "__main__":

    raise SystemExit(main())
