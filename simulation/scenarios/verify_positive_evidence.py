import json
import sqlite3

from datetime import datetime, timezone
from pathlib import Path

from gateway.telemetry.storage import DEFAULT_DATABASE

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.cdcac.evidence import EvidenceQualifier

from simulation.scenarios.live_evidence_evaluation import (
    decode_records
)


ROOT = Path(__file__).resolve().parents[2]


def verify_positive(manifest, flows, alerts):

    qualifier = EvidenceQualifier()

    results = []

    for request in manifest["requests"]:

        endpoints = (
            manifest["source_device"],
            manifest["destination_device"],
            request["source_port"],
            manifest["destination_port"]
        )

        lower = qualifier.safe_timestamp(
            request["started_at"]
        )

        upper = qualifier.safe_timestamp(
            request["completed_at"]
        )

        def matches(event, sensor, session, event_type):

            timestamp = qualifier.safe_timestamp(
                event.get("timestamp")
            )

            return (
                event.get("sensor") == sensor
                and event.get("session_id") == session
                and event.get("event_type") == event_type
                and qualifier.endpoints(event) == endpoints
                and qualifier.protocol(event) == "tcp"
                and timestamp is not None
                and lower <= timestamp <= upper
            )

        matching_flows = [
            flow for flow in flows
            if matches(
                flow,
                "zeek",
                manifest["zeek_session"],
                "flow_end"
            )
        ]

        matching_alerts = [
            alert for alert in alerts
            if matches(
                alert,
                "suricata",
                manifest["suricata_session"],
                "alert"
            )
            and isinstance(alert.get("security"), dict)
            and alert["security"].get("signature_id")
                == manifest["expected_signature"]
        ]

        evidence = []

        for flow in matching_flows:

            result = qualifier.qualify(
                flow,
                matching_alerts,
                manifest["zeek_session"],
                manifest["suricata_session"]
            )

            if result is not None:

                evidence.append({
                    "communication":
                        result["communication"].to_dict(),

                    "supporting_alert_ids":
                        result["supporting_alert_ids"]
                })

        results.append({
            "source_port": request["source_port"],

            "flow_count": len(matching_flows),

            "alert_count": len(matching_alerts),

            "qualified_count": len(evidence),

            "passed": (
                len(matching_flows) == 1
                and bool(matching_alerts)
                and len(evidence) == 1
            ),

            "evidence": evidence
        })

    flow_ids = [
        item["communication"]["evidence_id"]
        for result in results
        for item in result["evidence"]
    ]

    unique_evidence = (
        len(flow_ids) == len(set(flow_ids))
    )

    return {
        "connection_count": len(results),

        "passed_connections": sum(
            item["passed"] for item in results
        ),

        "qualified_communications": sum(
            item["qualified_count"]
            for item in results
        ),

        "unique_flow_evidence": unique_evidence,

        "passed": (
            bool(results)
            and all(item["passed"] for item in results)
            and unique_evidence
        ),

        "connections": results
    }


def main():

    manifest_path = (
        ROOT
        / "runtime"
        / "positive_evidence_experiment.json"
    )

    manifest = json.loads(
        manifest_path.read_text()
    )

    if (
        capture_session("zeek")
        != manifest["zeek_session"]
        or capture_session("suricata")
        != manifest["suricata_session"]
    ):

        raise RuntimeError(
            "Experiment capture sessions changed"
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

    result = verify_positive(
        manifest,
        flows,
        alerts
    )

    report = {
        "evaluation_type":
            "controlled_live_positive_evidence",

        "generated_at": utc_string(
            datetime.now(timezone.utc)
        ),

        "experiment": manifest,

        "malformed_flows": malformed_flows,

        "malformed_alerts": malformed_alerts,

        "results": result,

        "automatic_quarantine": False
    }

    output = (
        ROOT
        / "runtime"
        / "positive_evidence_result.json"
    )

    output.write_text(
        json.dumps(report, indent=2) + "\n"
    )

    print(json.dumps(report, indent=2))

    print("\nReport:", output)

    if not result["passed"]:

        raise SystemExit(1)


if __name__ == "__main__":

    main()
