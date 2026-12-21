import argparse
import json
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from gateway.telemetry.storage import DEFAULT_DATABASE

from intelligence.cdcac.incidents import parse_timestamp


def connect_readonly(database):

    path = Path(database).resolve()

    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA query_only = ON")

    return connection


def distribution(connection, column):

    if column not in ("status", "severity"):
        raise ValueError("Invalid distribution column")

    rows = connection.execute(f"""
        SELECT {column}, COUNT(*) AS total
        FROM security_incidents
        GROUP BY {column}
        ORDER BY total DESC
    """).fetchall()

    return {
        row[0]: row[1]
        for row in rows
    }


def decode_incident(row):

    result = dict(row)

    result["device_path"] = json.loads(
        result["device_path"]
    )

    return result


def summary(connection, limit=20):

    totals = connection.execute("""
        SELECT COUNT(*) AS total,
               COALESCE(SUM(
                   CASE WHEN status IN (
                       'open',
                       'acknowledged',
                       'investigating'
                   )
                   THEN 1 ELSE 0 END
               ), 0) AS active
        FROM security_incidents
    """).fetchone()

    latest = connection.execute("""
        SELECT snapshot_id,
               capture_session,
               generated_at,
               status,
               chain_count,
               alert_candidate_count
        FROM cdcac_snapshots
        ORDER BY generated_at DESC
        LIMIT 1
    """).fetchone()

    snapshot = dict(latest) if latest else None

    if snapshot:

        snapshot["age_seconds"] = round(
            (
                datetime.now(timezone.utc)
                - parse_timestamp(snapshot["generated_at"])
            ).total_seconds(),
            2
        )

    incidents = connection.execute("""
        SELECT *
        FROM security_incidents
        ORDER BY updated_at DESC, incident_id
        LIMIT ?
    """, (limit,)).fetchall()

    return {
        "total_incidents": totals["total"],
        "active_incidents": totals["active"],

        "candidate_records": connection.execute("""
            SELECT COUNT(*) FROM incident_candidates
        """).fetchone()[0],

        "audit_records": connection.execute("""
            SELECT COUNT(*) FROM incident_audit_log
        """).fetchone()[0],

        "status_distribution": distribution(
            connection, "status"
        ),

        "severity_distribution": distribution(
            connection, "severity"
        ),

        "latest_snapshot": snapshot,

        "recent_incidents": [
            decode_incident(row)
            for row in incidents
        ]
    }


def incident_details(connection, incident_id, limit=20):

    row = connection.execute("""
        SELECT *
        FROM security_incidents
        WHERE incident_id = ?
    """, (incident_id,)).fetchone()

    if row is None:
        raise KeyError("Incident not found")

    candidates = connection.execute("""
        SELECT *
        FROM incident_candidates
        WHERE incident_id = ?
        ORDER BY created_at DESC, candidate_fingerprint
        LIMIT ?
    """, (incident_id, limit)).fetchall()

    audit_rows = connection.execute("""
        SELECT *
        FROM incident_audit_log
        WHERE incident_id = ?
        ORDER BY audit_id DESC
        LIMIT ?
    """, (incident_id, limit)).fetchall()

    evidence = []

    for item in candidates:

        decoded = dict(item)

        decoded["payload"] = json.loads(
            decoded["payload"]
        )

        evidence.append(decoded)

    history = []

    for item in audit_rows:

        decoded = dict(item)

        decoded["metadata"] = json.loads(
            decoded["metadata"]
        )

        history.append(decoded)

    return {
        "incident": decode_incident(row),
        "recent_candidates": evidence,
        "recent_audit_history": history
    }


def main():

    parser = argparse.ArgumentParser(
        description="Persistent security incident analytics"
    )

    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_DATABASE
    )

    parser.add_argument(
        "--incident",
        help="Inspect a specific incident identifier"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=20
    )

    args = parser.parse_args()

    if not 1 <= args.limit <= 200:
        parser.error("limit must be between 1 and 200")

    try:

        with closing(
            connect_readonly(args.database)
        ) as connection:

            connection.execute("BEGIN")

            if args.incident:

                report = incident_details(
                    connection,
                    args.incident,
                    args.limit
                )

            else:

                report = summary(
                    connection,
                    args.limit
                )

            connection.rollback()

    except (sqlite3.Error, KeyError, ValueError) as error:

        print(f"[ERROR] {error}")

        return 1

    print(json.dumps(
        report,
        indent=2,
        allow_nan=False
    ))

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
