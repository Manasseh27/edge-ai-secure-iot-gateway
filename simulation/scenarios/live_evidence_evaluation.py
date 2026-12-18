import argparse
import json
import sqlite3

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway.telemetry.storage import DEFAULT_DATABASE

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.cdcac.evidence import (
    EvidenceQualifier,
    QUALIFYING_SIGNATURES
)


ROOT = Path(__file__).resolve().parents[2]


def decode_records(rows):

    records = []
    malformed = 0

    for row in rows:

        try:

            record = json.loads(row[0])

            if not isinstance(record, dict):
                raise ValueError("Invalid event structure")

            records.append(record)

        except (ValueError, TypeError):

            malformed += 1

    return records, malformed


def evaluate_records(
    flows,
    alerts,
    zeek_session,
    suricata_session
):

    qualifier = EvidenceQualifier()

    index = qualifier.build_alert_index(
        alerts,
        suricata_session
    )

    qualified = []
    rejected = 0

    for flow in flows:

        result = qualifier.qualify_indexed(
            flow,
            index,
            zeek_session,
            suricata_session
        )

        if result is None:

            rejected += 1
            continue

        qualified.append({
            "communication":
                result["communication"].to_dict(),

            "supporting_alert_ids":
                result["supporting_alert_ids"]
        })

    signature_counts = Counter()

    for alert in alerts:

        security = alert.get("security") or {}

        if not isinstance(security, dict):
            continue

        signature = security.get("signature_id")

        if type(signature) is int:

            signature_counts[str(signature)] += 1

    supporting_alerts = {
        alert_id
        for item in qualified
        for alert_id in item["supporting_alert_ids"]
    }

    return {
        "completed_flows": len(flows),

        "captured_alerts": len(alerts),

        "qualified_communications": len(qualified),

        "unqualified_flows": rejected,

        "unique_supporting_alerts":
            len(supporting_alerts),

        "signature_distribution":
            dict(signature_counts),

        "qualification_rate_percent":
            round(
                100 * len(qualified) / len(flows),
                4
            ) if flows else None,

        "qualified_evidence": qualified
    }


def evaluate_live(minutes):

    if not 1 <= minutes <= 60:
        raise ValueError(
            "Evaluation duration must be 1-60 minutes"
        )

    zeek_session = capture_session("zeek")

    suricata_session = capture_session("suricata")

    if not zeek_session or not suricata_session:

        raise RuntimeError(
            "Both monitoring sensors must be active"
        )

    now = datetime.now(timezone.utc)

    cutoff = utc_string(
        now - timedelta(minutes=minutes)
    )

    upper = utc_string(now)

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
        """, (zeek_session,)).fetchone()

        if not quality or quality[0] != "validated":

            raise RuntimeError(
                "Current Zeek capture is not validated"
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
            zeek_session,
            cutoff,
            upper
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
            suricata_session,
            cutoff,
            upper
        )).fetchall()

        flows, malformed_flows = decode_records(
            flow_rows
        )

        alerts, malformed_alerts = decode_records(
            alert_rows
        )

        result = evaluate_records(
            flows,
            alerts,
            zeek_session,
            suricata_session
        )

    finally:

        connection.close()

    if (
        capture_session("zeek") != zeek_session
        or capture_session("suricata") != suricata_session
    ):

        raise RuntimeError(
            "Capture session changed during evaluation"
        )

    return {
        "evaluation_type":
            "actual_captured_network_evidence",

        "generated_at": upper,

        "window_start": cutoff,

        "window_end": upper,

        "evaluation_minutes": minutes,

        "zeek_session": zeek_session,

        "suricata_session": suricata_session,

        "capture_validated": True,

        "qualifying_signatures":
            sorted(QUALIFYING_SIGNATURES),

        "malformed_flows": malformed_flows,

        "malformed_alerts": malformed_alerts,

        "automatic_quarantine": False,

        "results": result,

        "limitations": [
            "Observational evaluation without attack labels",
            "Completed flows selected by start timestamp",
            "Qualification is not proof of compromise",
            "No detection accuracy or false-positive estimate"
        ]
    }


def main():

    parser = argparse.ArgumentParser(
        description="Evaluate actual captured CDCAC evidence"
    )

    parser.add_argument(
        "--minutes",
        type=int,
        default=10
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=None
    )

    args = parser.parse_args()

    report = evaluate_live(args.minutes)

    print("=" * 80)
    print("EDGE AI SECURE IoT GATEWAY")
    print("LIVE CAPTURED EVIDENCE EVALUATION")
    print("=" * 80)

    summary = dict(report["results"])

    evidence = summary.pop("qualified_evidence")

    print(json.dumps(summary, indent=2))

    print("\n===== EVIDENCE PROVENANCE =====")

    if evidence:

        print(json.dumps(evidence[:10], indent=2))

    else:

        print("No qualifying communications observed")

    print("\nCapture validated: TRUE")

    print("Automatic quarantine: DISABLED")

    print("Evaluation type: ACTUAL CAPTURED TELEMETRY")

    if args.output:

        args.output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        args.output.write_text(
            json.dumps(report, indent=2) + "\n"
        )

        print("\nReport saved:", args.output)


if __name__ == "__main__":

    main()
