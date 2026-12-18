import argparse
import json
import sqlite3

from datetime import datetime, timezone
from pathlib import Path

from gateway.telemetry.storage import DEFAULT_DATABASE

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.cdcac.evidence import (
    EvidenceQualifier
)

from simulation.scenarios.live_evidence_evaluation import (
    decode_records
)


ROOT = Path(__file__).resolve().parents[2]


def verify_experiment(manifest, flows, alerts):

    source = manifest["source_device"]

    destination = manifest["destination_device"]

    signature = manifest["expected_signature"]

    qualifier = EvidenceQualifier()

    matching_alerts = []

    for alert in alerts:

        security = alert.get("security") or {}

        if not isinstance(security, dict):
            continue

        endpoints = qualifier.endpoints(alert)

        if endpoints is None:
            continue

        if (
            alert.get("sensor") == "suricata"
            and alert.get("event_type") == "alert"
            and alert.get("session_id")
                == manifest["suricata_session"]
            and endpoints[0] == source
            and endpoints[1] == destination
            and endpoints[3] == 8080
            and qualifier.protocol(alert) == "tcp"
            and security.get("signature_id") == signature
        ):

            matching_alerts.append(alert)

    matching_flows = []

    for flow in flows:

        endpoints = qualifier.endpoints(flow)

        if endpoints is None:
            continue

        if (
            flow.get("sensor") == "zeek"
            and flow.get("event_type") == "flow_end"
            and flow.get("session_id")
                == manifest["zeek_session"]
            and endpoints[0] == source
            and endpoints[1] == destination
            and endpoints[3] == 8080
            and qualifier.protocol(flow) == "tcp"
        ):

            matching_flows.append(flow)

    qualified = []

    for flow in matching_flows:

        result = qualifier.qualify(
            flow,
            matching_alerts,
            manifest["zeek_session"],
            manifest["suricata_session"]
        )

        if result is not None:

            qualified.append(
                result["communication"].to_dict()
            )

    checks = {
        "actual_zeek_flow_observed":
            bool(matching_flows),

        "expected_suricata_alert_observed":
            bool(matching_alerts),

        "generic_alert_excluded_from_cdcac":
            bool(matching_alerts)
            and bool(matching_flows)
            and not qualified
    }

    return {
        "checks": checks,

        "passed": all(checks.values()),

        "matching_flow_count":
            len(matching_flows),

        "matching_alert_count":
            len(matching_alerts),

        "qualified_communication_count":
            len(qualified),

        "flow_event_ids": [
            flow["event_id"]
            for flow in matching_flows
        ],

        "alert_event_ids": [
            alert["event_id"]
            for alert in matching_alerts
        ],

        "qualified_communications":
            qualified
    }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--manifest",
        type=Path,
        default=(
            ROOT
            / "runtime"
            / "controlled_evidence_experiment.json"
        )
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=(
            ROOT
            / "runtime"
            / "controlled_evidence_result.json"
        )
    )

    args = parser.parse_args()

    manifest = json.loads(
        args.manifest.read_text()
    )

    if (
        capture_session("zeek")
        != manifest["zeek_session"]
        or capture_session("suricata")
        != manifest["suricata_session"]
    ):

        raise RuntimeError(
            "Experiment capture sessions are no longer active"
        )

    database = Path(DEFAULT_DATABASE).resolve()

    connection = sqlite3.connect(
        database.as_uri() + "?mode=ro",
        uri=True,
        timeout=30
    )

    try:

        connection.execute("PRAGMA query_only = ON")

        connection.execute("BEGIN")

        quality = connection.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (
            manifest["zeek_session"],
        )).fetchone()

        if not quality or quality[0] != "validated":

            raise RuntimeError(
                "Experiment capture is not validated"
            )

        flow_rows = connection.execute("""
            SELECT payload
            FROM events
            WHERE sensor = 'zeek'
              AND session_id = ?
              AND event_type = 'flow_end'
              AND timestamp >= ?
              AND timestamp <= ?
            ORDER BY timestamp
        """, (
            manifest["zeek_session"],
            manifest["started_at"],
            manifest["completed_at"]
        )).fetchall()

        alert_rows = connection.execute("""
            SELECT payload
            FROM events
            WHERE sensor = 'suricata'
              AND session_id = ?
              AND event_type = 'alert'
              AND timestamp >= ?
              AND timestamp <= ?
            ORDER BY timestamp
        """, (
            manifest["suricata_session"],
            manifest["started_at"],
            manifest["completed_at"]
        )).fetchall()

        flows, malformed_flows = decode_records(
            flow_rows
        )

        alerts, malformed_alerts = decode_records(
            alert_rows
        )

    finally:

        connection.close()

    if (
        capture_session("zeek")
        != manifest["zeek_session"]
        or capture_session("suricata")
        != manifest["suricata_session"]
    ):

        raise RuntimeError(
            "Capture session changed during verification"
        )

    result = verify_experiment(
        manifest,
        flows,
        alerts
    )

    report = {
        "evaluation_type":
            "controlled_live_negative_control",

        "generated_at": utc_string(
            datetime.now(timezone.utc)
        ),

        "experiment": manifest,

        "malformed_flows": malformed_flows,

        "malformed_alerts": malformed_alerts,

        "results": result,

        "automatic_quarantine": False
    }

    args.output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    args.output.write_text(
        json.dumps(report, indent=2) + "\n"
    )

    print("=" * 72)
    print("CONTROLLED LIVE EVIDENCE VERIFICATION")
    print("=" * 72)

    for check, passed in result["checks"].items():

        status = "PASS" if passed else "FAIL"

        print(f"[{status}] {check}")

    print(json.dumps(result, indent=2))

    print("\nReport:", args.output)

    if not result["passed"]:

        raise SystemExit(1)


if __name__ == "__main__":

    main()
