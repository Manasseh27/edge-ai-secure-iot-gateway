import json
import sqlite3
import subprocess
import sys
import time
import uuid

from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.cdcac.adapter import LiveCorrelationAdapter
from intelligence.cdcac.engine import CDCACEngine
from intelligence.cdcac.schema import RiskObservation, parse_time

from simulation.scenarios.verify_positive_evidence import (
    verify_positive
)


ROOT = Path(__file__).resolve().parents[2]

DATABASE = (
    ROOT / "database/telemetry/data/telemetry.db"
)

LINKS = (
    {
        "namespace": "iot-camera",
        "source_device": "IOT-001",
        "source_ip": "10.10.10.11",
        "destination_device": "IOT-005",
        "destination_ip": "10.10.10.15",
        "destination_port": 445,
        "expected_signature": 1000002
    },
    {
        "namespace": "iot-lock",
        "source_device": "IOT-003",
        "source_ip": "10.10.10.13",
        "destination_device": "IOT-001",
        "destination_ip": "10.10.10.11",
        "destination_port": 22,
        "expected_signature": 1000003
    }
)


def now():
    return datetime.now(timezone.utc)


def read_configuration():

    configuration = yaml.safe_load(
        (ROOT / "config/cdcac.yaml").read_text()
    )["cdcac"]

    risk = yaml.safe_load(
        (ROOT / "config/risk.yaml").read_text()
    )["risk"]

    if (
        configuration["enforcement"]["automatic_quarantine"]
        or risk["enforcement"]["automatic_quarantine"]
    ):
        raise RuntimeError(
            "Automatic quarantine must remain disabled"
        )

    return configuration


def connect_readonly():

    connection = sqlite3.connect(
        DATABASE.as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")

    return connection


def assert_sessions(sessions):

    for sensor, expected in sessions.items():

        if capture_session(sensor) != expected:
            raise RuntimeError(
                f"{sensor} capture session changed"
            )


def controlled_connection(link):

    client = """
import json
import socket
import sys

source, destination, port = sys.argv[1:]

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

    sock.settimeout(2)
    sock.bind((source, 0))

    source_port = sock.getsockname()[1]

    result = sock.connect_ex(
        (destination, int(port))
    )

    print(json.dumps({
        "source_port": source_port,
        "connection_result": result
    }))
"""

    started = utc_string(now())

    process = subprocess.run(
        [
            "ip", "netns", "exec",
            link["namespace"],
            sys.executable, "-c", client,
            link["source_ip"],
            link["destination_ip"],
            str(link["destination_port"])
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=True
    )

    result = json.loads(process.stdout)

    result["started_at"] = started
    result["completed_at"] = utc_string(now())

    return result


def collect_link(link, sessions):

    manifest = {
        **link,
        "experiment_id": str(uuid.uuid4()),
        "experiment_type":
            "controlled_tcp_positive_evidence",
        "started_at": utc_string(now()),
        "zeek_session": sessions["zeek"],
        "suricata_session": sessions["suricata"],
        "expected_cdcac_qualification": True,
        "automatic_quarantine": False,
        "requests": []
    }

    for _ in range(2):

        assert_sessions(sessions)

        request = controlled_connection(link)

        manifest["requests"].append(request)

        print(
            f"[CONNECTION] "
            f"{link['source_device']} -> "
            f"{link['destination_device']} | "
            f"source_port={request['source_port']} | "
            f"result={request['connection_result']}",
            flush=True
        )

        time.sleep(2)

    manifest["completed_at"] = utc_string(now())

    return manifest


def load_events(
    connection,
    sensor,
    session,
    event_type,
    start,
    end
):

    rows = connection.execute("""
        SELECT payload
        FROM events
        WHERE sensor = ?
          AND session_id = ?
          AND event_type = ?
          AND timestamp BETWEEN ? AND ?
        ORDER BY timestamp
    """, (
        sensor,
        session,
        event_type,
        utc_string(start),
        utc_string(end)
    )).fetchall()

    return [json.loads(row[0]) for row in rows]


def summarize(result):

    return {
        "nodes": result["node_count"],
        "edges": result["edge_count"],
        "chains": [
            chain.to_dict()
            for chain in result["chains"]
        ],
        "alert_candidates": len(
            result["alert_candidates"]
        )
    }


def replay_controls(engine, first, second):

    first_time = parse_time(first.timestamp)
    second_time = parse_time(second.timestamp)

    if (
        first.capture_session != second.capture_session
        or first.source_device != second.destination_device
        or first_time >= second_time
    ):
        raise ValueError("Invalid replay evidence sequence")

    midpoint = first_time + (
        second_time - first_time
    ) / 2

    observations = [
        RiskObservation(
            "REPLAY-1",
            first.destination_device,
            utc_string(first_time - timedelta(seconds=1)),
            75.0,
            first.capture_session
        ),
        RiskObservation(
            "REPLAY-2",
            first.source_device,
            utc_string(midpoint),
            75.0,
            first.capture_session
        ),
        RiskObservation(
            "REPLAY-3",
            second.source_device,
            utc_string(second_time + timedelta(seconds=1)),
            75.0,
            first.capture_session
        )
    ]

    positive = engine.correlate(
        observations,
        [first, second]
    )

    negative = engine.correlate(
        observations,
        [first]
    )

    passed = (
        any(
            chain.device_ids == (
                first.destination_device,
                first.source_device,
                second.source_device
            )
            for chain in positive["alert_candidates"]
        )
        and not negative["chains"]
    )

    return {
        "evaluation_type":
            "captured_evidence_with_simulated_risk",
        "risk_observations_simulated": True,
        "observations": [
            observation.to_dict()
            for observation in observations
        ],
        "positive": summarize(positive),
        "missing_link_control": summarize(negative),
        "passed": passed
    }


def main():

    configuration = read_configuration()
    engine = CDCACEngine(configuration)

    sessions = {
        sensor: capture_session(sensor)
        for sensor in ("zeek", "suricata")
    }

    if not all(sessions.values()):
        raise RuntimeError("Monitoring sensors unavailable")

    with connect_readonly() as connection:

        quality = connection.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (sessions["zeek"],)).fetchone()

        if not quality or quality[0] != "validated":
            raise RuntimeError("Capture is not validated")

    started = now()

    print("=" * 75)
    print("MULTI-DEVICE CDCAC EVALUATION")
    print("=" * 75)

    first_manifest = collect_link(LINKS[0], sessions)

    time.sleep(15)

    second_manifest = collect_link(LINKS[1], sessions)

    print(
        "Waiting 75 seconds for telemetry processing...",
        flush=True
    )

    time.sleep(75)

    assert_sessions(sessions)

    finished = now()

    connection = connect_readonly()

    try:

        flows = load_events(
            connection,
            "zeek",
            sessions["zeek"],
            "flow_end",
            started - timedelta(seconds=10),
            finished
        )

        alerts = load_events(
            connection,
            "suricata",
            sessions["suricata"],
            "alert",
            started - timedelta(seconds=10),
            finished
        )

        reports = [
            verify_positive(manifest, flows, alerts)
            for manifest in (
                first_manifest,
                second_manifest
            )
        ]

        evidence_passed = all(
            report["passed"]
            for report in reports
        )

        report = {
            "experiment_id": str(uuid.uuid4()),
            "evaluation_type":
                "controlled_live_multi_device_evaluation",
            "sessions": sessions,
            "generated_at": utc_string(finished),
            "link_manifests": [
                first_manifest,
                second_manifest
            ],
            "link_results": reports,
            "evidence_passed": evidence_passed,
            "automatic_quarantine": False,
            "live_correlation": None,
            "controlled_replay": None
        }

        if evidence_passed:

            identity = connection.execute("""
                SELECT model_version,
                       model_manifest_sha256,
                       policy_version
                FROM risk_results
                WHERE capture_session = ?
                  AND assessment_status = 'assessed'
                ORDER BY window_end DESC
                LIMIT 1
            """, (sessions["zeek"],)).fetchone()

            if identity is None:
                raise RuntimeError(
                    "No assessed risk observations"
                )

            adapter = LiveCorrelationAdapter(
                connection,
                configuration
            )

            snapshot = adapter.load(
                sessions["zeek"],
                sessions["suricata"],
                identity["model_version"],
                identity["model_manifest_sha256"],
                identity["policy_version"],
                finished
            )

            if snapshot["status"] != "available":
                raise RuntimeError(
                    f"CDCAC unavailable: {snapshot['status']}"
                )

            evidence_index = {
                item.evidence_id: item
                for item in snapshot["communications"]
            }

            groups = []

            for result in reports:

                ids = {
                    item["communication"]["evidence_id"]
                    for request in result["connections"]
                    for item in request["evidence"]
                }

                if not ids or not ids <= evidence_index.keys():
                    raise RuntimeError(
                        "Verified evidence missing from live adapter"
                    )

                groups.append(sorted(
                    (evidence_index[item] for item in ids),
                    key=lambda item: parse_time(item.timestamp)
                ))

            communications = groups[0] + groups[1]

            live = engine.correlate(
                snapshot["observations"],
                communications
            )

            report["model_identity"] = dict(identity)

            report["live_correlation"] = {
                "risk_observations_simulated": False,
                **summarize(live)
            }

            report["controlled_replay"] = replay_controls(
                engine,
                groups[0][0],
                groups[1][0]
            )

        assert_sessions(sessions)

        output = (
            ROOT / "runtime"
            / f"multi_device_{report['experiment_id']}.json"
        )

        output.parent.mkdir(parents=True, exist_ok=True)

        output.write_text(
            json.dumps(report, indent=2, allow_nan=False)
            + "\n"
        )

        print("\n===== EVALUATION SUMMARY =====")

        print(json.dumps({
            "evidence_passed": evidence_passed,
            "live_correlation": report["live_correlation"],
            "controlled_replay": report["controlled_replay"],
            "automatic_quarantine": False
        }, indent=2))

        print("\nReport:", output)

        replay = report["controlled_replay"]

        return 0 if (
            evidence_passed
            and replay is not None
            and replay["passed"]
        ) else 1

    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
