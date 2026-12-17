import json
import os
import sqlite3
import subprocess
import sys

from datetime import datetime, timezone
from pathlib import Path

from gateway.telemetry.storage import DEFAULT_DATABASE

from gateway.features.window_engine import capture_session

from intelligence.cdcac.schema import parse_time


ROOT = Path(__file__).resolve().parents[1]

PYTHON = str(ROOT / ".venv/bin/python")

SERVICES = (
    "zeek",
    "suricata",
    "ingestion",
    "accounting",
    "features",
    "inference",
    "risk",
    "cdcac"
)


def heading(title):

    print("\n" + "=" * 85)

    print(title)

    print("=" * 85)


def run(command):

    result = subprocess.run(
        command,
        cwd=ROOT,
        check=False
    )

    if result.returncode:

        print(
            f"[ERROR] Command exited with "
            f"status {result.returncode}"
        )


def connect():

    connection = sqlite3.connect(
        DEFAULT_DATABASE.resolve().as_uri()
        + "?mode=ro",
        uri=True,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


def system_health():

    heading("LIVE SYSTEM HEALTH")

    for component in SERVICES:

        unit = f"edge-gateway-{component}.service"

        result = subprocess.run(
            ["systemctl", "is-active", unit],
            capture_output=True,
            text=True
        )

        print(
            f"{component:20}"
            f"{result.stdout.strip()}"
        )

    run([
        PYTHON,
        str(ROOT / "scripts/device_manager.py"),
        "status"
    ])


def network_topology():

    heading("VIRTUAL CAMPUS NETWORK")

    run(["ovs-vsctl", "show"])

    run(["ip", "netns", "list"])


def telemetry():

    heading("LIVE SECURITY TELEMETRY")

    zeek = capture_session("zeek")

    suricata = capture_session("suricata")

    if not zeek or not suricata:

        print("Capture sensors unavailable")

        return

    connection = connect()

    try:

        rows = connection.execute("""
            SELECT
                sensor,
                event_type,
                COUNT(*) AS events
            FROM events
            WHERE
                (sensor = 'zeek' AND session_id = ?)
                OR
                (sensor = 'suricata' AND session_id = ?)
            GROUP BY sensor, event_type
            ORDER BY sensor, event_type
        """, (zeek, suricata)).fetchall()

        print(
            f"{'Sensor':15}"
            f"{'Event type':25}"
            f"{'Count':>12}"
        )

        for row in rows:

            print(
                f"{row['sensor']:15}"
                f"{row['event_type']:25}"
                f"{row['events']:>12}"
            )

        rows = connection.execute("""
            SELECT
                timestamp,
                sensor,
                event_type,
                source_device,
                destination_device,
                protocol
            FROM events
            WHERE
                (sensor = 'zeek' AND session_id = ?)
                OR
                (sensor = 'suricata' AND session_id = ?)
            ORDER BY timestamp DESC
            LIMIT 8
        """, (zeek, suricata)).fetchall()

        print("\nLatest captured events:")

        for row in rows:

            print(json.dumps(dict(row)))

    finally:

        connection.close()


def features():

    heading("LIVE BEHAVIORAL FEATURE INTELLIGENCE")

    session = capture_session("zeek")

    if not session:

        print("Zeek unavailable")

        return

    connection = connect()

    try:

        rows = connection.execute("""
            SELECT payload
            FROM feature_vectors
            WHERE capture_session = ?
            ORDER BY window_end DESC
            LIMIT 100
        """, (session,)).fetchall()

        latest = {}

        for row in rows:

            vector = json.loads(row["payload"])

            latest.setdefault(
                vector["device_id"],
                vector
            )

        for device, vector in sorted(latest.items()):

            print("\nDevice:", device)

            age = (
                datetime.now(timezone.utc)
                - parse_time(vector["window_end"])
            ).total_seconds()

            print("Observation age:", round(age, 2))

            print(
                "Quality:",
                vector["quality_status"]
            )

            for key in (
                "tx_bytes",
                "rx_bytes",
                "total_packets",
                "packets_per_second",
                "average_ip_packet_size",
                "unique_peers",
                "unique_destination_ports",
                "http_requests",
                "dns_queries",
                "ids_alerts"
            ):

                print(
                    f"  {key:30}"
                    f"{vector.get(key, 'unavailable')}"
                )

        if not latest:

            print("No current-session feature vectors")

    finally:

        connection.close()


def inference():

    heading("HYBRID AI INTELLIGENCE")

    run([
        PYTHON,
        "-m",
        "intelligence.inference.analytics",
        "--minutes",
        "10"
    ])


def risk():

    heading("EXPLAINABLE DEVICE SECURITY RISK")

    run([
        PYTHON,
        "-m",
        "intelligence.risk.analytics"
    ])


def cdcac():

    heading("LIVE CDCAC CORRELATION INTELLIGENCE")

    zeek = capture_session("zeek")

    suricata = capture_session("suricata")

    if not zeek or not suricata:

        print("Capture sensors unavailable")

        return

    connection = connect()

    try:

        row = connection.execute("""
            SELECT payload
            FROM cdcac_snapshots
            WHERE capture_session = ?
              AND suricata_session = ?
            ORDER BY generated_at DESC
            LIMIT 1
        """, (zeek, suricata)).fetchone()

        if not row:

            print("No current-session snapshot")

            return

        snapshot = json.loads(row["payload"])

        age = (
            datetime.now(timezone.utc)
            - parse_time(snapshot["generated_at"])
        ).total_seconds()

        print("Snapshot age:", round(age, 2), "seconds")

        print(
            "Freshness:",
            "CURRENT" if 0 <= age <= 20
            else "STALE"
        )

        for key in (
            "status",
            "algorithm_version",
            "node_count",
            "edge_count",
            "chain_count",
            "alert_candidate_count",
            "maximum_propagation_score",
            "automatic_quarantine"
        ):

            print(f"{key:32}: {snapshot[key]}")

        print("\nCurrent correlated chains:")

        print(json.dumps(
            snapshot["chains"],
            indent=2
        ))

    finally:

        connection.close()


def evaluation():

    heading("CONTROLLED SYNTHETIC CDCAC EVALUATION")

    report_path = (
        ROOT / "documentation/reports"
        / "cdcac_synthetic_evaluation.json"
    )

    if not report_path.is_file():

        print("Evaluation report unavailable")

        return

    report = json.loads(report_path.read_text())

    print("Evaluation type:", report["evaluation_type"])
    print("Generated at:", report["generated_at"])
    print("Algorithm version:", report["algorithm_version"])

    print()

    print(
        f"{'Scenario':40}"
        f"{'Expected':>10}"
        f"{'Actual':>10}"
        f"{'Chains':>10}"
        f"{'Result':>10}"
    )

    print("-" * 80)

    for row in report["results"]:

        expected = "ALERT" if row["expected_alert"] else "NONE"

        actual = "ALERT" if row["predicted_alert"] else "NONE"

        status = "PASS" if row["passed"] else "FAIL"

        print(
            f"{row['scenario']:40}"
            f"{expected:>10}"
            f"{actual:>10}"
            f"{row['chain_count']:>10}"
            f"{status:>10}"
        )

    print("\n===== MEASURED EVALUATION RESULTS =====")

    print(json.dumps(report["summary"], indent=2))

    print("\n===== STRONGEST POSITIVE SCENARIO =====")

    chains = [
        row["strongest_chain"]
        for row in report["results"]
        if row["strongest_chain"] is not None
    ]

    if chains:

        strongest = max(
            chains,
            key=lambda item: (
                item["depth"],
                item["propagation_score"]
            )
        )

        print(json.dumps(strongest, indent=2))

    print("\n===== EVALUATION LIMITATIONS =====")

    for limitation in report["limitations"]:

        print("-", limitation)

    print("\nAutomatic quarantine: DISABLED")


def tests():

    heading("AUTOMATED REGRESSION TESTS")

    run([
        PYTHON,
        "-m",
        "pytest",
        "tests/unit/",
        "-q"
    ])


def development():

    heading("PROJECT DEVELOPMENT HISTORY")

    run([
        "git",
        "log",
        "--oneline",
        "-12"
    ])

    print("\nImplemented:")

    print("Virtual campus network")
    print("Security telemetry")
    print("Behavioral feature engineering")
    print("Hybrid AI intelligence")
    print("Explainable risk assessment")
    print("Live CDCAC correlation")

    print("\nUpcoming:")

    print("Live controlled security evaluation")
    print("Zero-trust onboarding")
    print("Network quarantine")
    print("Backend and WebSockets")
    print("Graphical SOC dashboard")
    print("Final research benchmarking")


def main():

    actions = {
        "1": system_health,
        "2": network_topology,
        "3": telemetry,
        "4": features,
        "5": inference,
        "6": risk,
        "7": cdcac,
        "8": evaluation,
        "9": tests,
        "10": development
    }

    while True:

        heading("EDGE AI SECURE IoT GATEWAY")

        print("PROJECT REVIEW CONSOLE")
        print("Research Prototype | Live Intelligence")

        print("""
 [1]  Live System Health
 [2]  Virtual Campus Network
 [3]  Live Security Telemetry
 [4]  Behavioral Feature Intelligence
 [5]  Hybrid AI Intelligence
 [6]  Explainable Device Risk
 [7]  Live CDCAC Intelligence
 [8]  Synthetic CDCAC Evaluation
 [9]  Automated Regression Tests
 [10] Development Progress

 [0]  Exit
""")

        try:

            choice = input(
                "Select demonstration: "
            ).strip()

        except (EOFError, KeyboardInterrupt):

            break

        if choice == "0":

            break

        action = actions.get(choice)

        if action is None:

            print("Invalid selection")

            continue

        try:

            action()

        except Exception as error:

            print(
                f"[ERROR] {type(error).__name__}: "
                f"{error}"
            )

        try:

            input("\nPress Enter to return...")

        except (EOFError, KeyboardInterrupt):

            break

    print("\nReview console closed.")

    print("Background services remain unchanged.")


if __name__ == "__main__":

    main()
