import hashlib
import json

from collections.abc import Mapping
from datetime import datetime, timezone

from gateway.trust.engine import parse_timestamp


DECISIONS = {
    "eligible",
    "restricted",
    "denied"
}

ASSESSMENT_STATUSES = {
    "assessed",
    "unavailable"
}

EPOCH = datetime(
    1970, 1, 1,
    tzinfo=timezone.utc
)


class TrustConflictError(RuntimeError):

    pass


def canonical_json(value):

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )


def decision_fingerprint(value):

    return hashlib.sha256(
        canonical_json(value).encode("utf-8")
    ).hexdigest()


def timestamp_microseconds(value):

    delta = parse_timestamp(value) - EPOCH

    return (
        delta.days * 86400 * 1000000
        + delta.seconds * 1000000
        + delta.microseconds
    )


def validate_assessment(result):

    if not isinstance(result, Mapping):
        raise ValueError("Invalid trust assessment")

    required = {
        "device_id",
        "trust_policy_version",
        "evaluated_at",
        "decision",
        "assessment_status",
        "authorization_eligible",
        "network_authorization_granted",
        "automatic_quarantine",
        "reasons"
    }

    if not required.issubset(result):
        raise ValueError("Incomplete trust assessment")

    for field in (
        "device_id",
        "trust_policy_version"
    ):

        value = result[field]

        if (
            not isinstance(value, str)
            or not value.strip()
        ):
            raise ValueError(
                f"Invalid assessment field: {field}"
            )

    if result["decision"] not in DECISIONS:
        raise ValueError("Invalid trust decision")

    if result["assessment_status"] not in ASSESSMENT_STATUSES:
        raise ValueError("Invalid assessment status")

    if type(result["authorization_eligible"]) is not bool:
        raise ValueError("Invalid eligibility flag")

    expected_eligibility = (
        result["decision"] == "eligible"
    )

    if result["authorization_eligible"] != expected_eligibility:
        raise ValueError("Inconsistent eligibility")

    if (
        result["assessment_status"] == "unavailable"
        and result["decision"] != "denied"
    ):

        raise ValueError(
            "Unavailable assessments must be denied"
        )

    if result["network_authorization_granted"] is not False:
        raise ValueError("Network authorization is not permitted")

    if result["automatic_quarantine"] is not False:
        raise ValueError("Automatic quarantine is not permitted")

    reasons = result["reasons"]

    if (
        not isinstance(reasons, list)
        or not reasons
        or any(
            not isinstance(reason, str)
            or not reason.strip()
            for reason in reasons
        )
    ):
        raise ValueError("Invalid assessment reasons")

    normalized = dict(result)

    normalized["evaluated_at"] = parse_timestamp(
        result["evaluated_at"]
    ).isoformat()

    # Ensure the entire assessment can be serialized
    # before any database changes occur.

    canonical_json(normalized)

    return normalized


class TrustStorage:

    def __init__(self, connection):

        self.connection = connection

        if connection.in_transaction:
            raise RuntimeError(
                "Trust storage requires an idle connection"
            )

        self.connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS trust_assessments (

                assessment_id TEXT PRIMARY KEY,

                device_id TEXT NOT NULL,

                policy_version TEXT NOT NULL,

                evaluated_at TEXT NOT NULL,

                evaluated_at_us INTEGER NOT NULL,

                decision TEXT NOT NULL CHECK (
                    decision IN (
                        'eligible',
                        'restricted',
                        'denied'
                    )
                ),

                assessment_status TEXT NOT NULL CHECK (
                    assessment_status IN (
                        'assessed',
                        'unavailable'
                    )
                ),

                authorization_eligible INTEGER NOT NULL
                    CHECK (authorization_eligible IN (0, 1)),

                payload TEXT NOT NULL,

                UNIQUE (
                    device_id,
                    evaluated_at_us
                ),

                CHECK (
                    (
                        decision = 'eligible'
                        AND authorization_eligible = 1
                    )
                    OR
                    (
                        decision != 'eligible'
                        AND authorization_eligible = 0
                    )
                ),

                CHECK (
                    assessment_status != 'unavailable'
                    OR decision = 'denied'
                )
            );

            CREATE INDEX IF NOT EXISTS
                idx_trust_device_time

            ON trust_assessments (
                device_id,
                evaluated_at_us DESC
            );

            CREATE TABLE IF NOT EXISTS trust_transitions (

                transition_id INTEGER PRIMARY KEY AUTOINCREMENT,

                device_id TEXT NOT NULL,

                previous_assessment_id TEXT,

                current_assessment_id TEXT NOT NULL UNIQUE,

                previous_decision TEXT,

                current_decision TEXT NOT NULL,

                previous_policy_version TEXT,

                current_policy_version TEXT NOT NULL,

                previous_assessment_status TEXT,

                current_assessment_status TEXT NOT NULL,

                transitioned_at TEXT NOT NULL,

                FOREIGN KEY (previous_assessment_id)
                    REFERENCES trust_assessments(assessment_id),

                FOREIGN KEY (current_assessment_id)
                    REFERENCES trust_assessments(assessment_id)
            );

            CREATE INDEX IF NOT EXISTS
                idx_trust_transition_device

            ON trust_transitions (
                device_id,
                transition_id DESC
            );

            CREATE TRIGGER IF NOT EXISTS
                protect_trust_assessment_update

            BEFORE UPDATE ON trust_assessments

            BEGIN

                SELECT RAISE(
                    ABORT,
                    'Trust assessments are append-only'
                );

            END;

            CREATE TRIGGER IF NOT EXISTS
                protect_trust_assessment_delete

            BEFORE DELETE ON trust_assessments

            BEGIN

                SELECT RAISE(
                    ABORT,
                    'Trust assessments are append-only'
                );

            END;

            CREATE TRIGGER IF NOT EXISTS
                protect_trust_transition_update

            BEFORE UPDATE ON trust_transitions

            BEGIN

                SELECT RAISE(
                    ABORT,
                    'Trust transitions are append-only'
                );

            END;

            CREATE TRIGGER IF NOT EXISTS
                protect_trust_transition_delete

            BEFORE DELETE ON trust_transitions

            BEGIN

                SELECT RAISE(
                    ABORT,
                    'Trust transitions are append-only'
                );

            END;
        """)

        self.connection.commit()

    def record(self, assessment):

        return self.record_many([assessment])[0]

    def record_many(self, assessments):

        assessments = list(assessments)

        if not assessments:
            raise ValueError("Empty assessment batch")

        if self.connection.in_transaction:

            raise RuntimeError(
                "Assessment recording requires an idle connection"
            )

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            return [
                self._record_in_transaction(assessment)
                for assessment in assessments
            ]

    def _record_in_transaction(self, assessment):

        assessment = validate_assessment(assessment)

        identifier = decision_fingerprint(assessment)

        device_id = assessment["device_id"]

        evaluated_at = assessment["evaluated_at"]

        evaluated_at_us = timestamp_microseconds(
            evaluated_at
        )

        policy_version = assessment[
            "trust_policy_version"
        ]

        decision = assessment["decision"]

        assessment_status = assessment[
            "assessment_status"
        ]

        existing = self.connection.execute("""
            SELECT assessment_id
            FROM trust_assessments
            WHERE assessment_id = ?
        """, (identifier,)).fetchone()

        if existing is not None:

            return {
                "assessment_id": identifier,
                "inserted": False,
                "transition_created": False,
                "duplicate": True
            }

        previous = self.connection.execute("""
            SELECT
                assessment_id,
                evaluated_at_us,
                decision,
                policy_version,
                assessment_status

            FROM trust_assessments

            WHERE device_id = ?

            ORDER BY evaluated_at_us DESC

            LIMIT 1
        """, (device_id,)).fetchone()

        if (
            previous is not None
            and evaluated_at_us <= previous[1]
        ):

            raise TrustConflictError(
                "Out-of-order or conflicting assessment"
            )

        self.connection.execute("""
            INSERT INTO trust_assessments (
                assessment_id,
                device_id,
                policy_version,
                evaluated_at,
                evaluated_at_us,
                decision,
                assessment_status,
                authorization_eligible,
                payload
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            identifier,
            device_id,
            policy_version,
            evaluated_at,
            evaluated_at_us,
            decision,
            assessment_status,
            int(
                assessment["authorization_eligible"]
            ),
            canonical_json(assessment)
        ))

        transition = (
            previous is None
            or previous[2] != decision
            or previous[3] != policy_version
            or previous[4] != assessment_status
        )

        if transition:

            self.connection.execute("""
                INSERT INTO trust_transitions (

                    device_id,

                    previous_assessment_id,

                    current_assessment_id,

                    previous_decision,

                    current_decision,

                    previous_policy_version,

                    current_policy_version,

                    previous_assessment_status,

                    current_assessment_status,

                    transitioned_at
                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                device_id,
                previous[0] if previous else None,
                identifier,
                previous[2] if previous else None,
                decision,
                previous[3] if previous else None,
                policy_version,
                previous[4] if previous else None,
                assessment_status,
                evaluated_at
            ))

        return {
            "assessment_id": identifier,
            "inserted": True,
            "transition_created": transition,
            "duplicate": False
        }

    def latest(self, device_id):

        row = self.connection.execute("""
            SELECT assessment_id, payload

            FROM trust_assessments

            WHERE device_id = ?

            ORDER BY evaluated_at_us DESC

            LIMIT 1
        """, (device_id,)).fetchone()

        if row is None:
            return None

        return {
            "assessment_id": row[0],
            "assessment": json.loads(row[1])
        }

    @staticmethod
    def validate_limit(limit):

        if (
            type(limit) is not int
            or not 1 <= limit <= 1000
        ):
            raise ValueError("Invalid history limit")

    def history(self, device_id, limit=100):

        self.validate_limit(limit)

        rows = self.connection.execute("""
            SELECT assessment_id, payload

            FROM trust_assessments

            WHERE device_id = ?

            ORDER BY evaluated_at_us DESC

            LIMIT ?
        """, (device_id, limit)).fetchall()

        return [
            {
                "assessment_id": row[0],
                "assessment": json.loads(row[1])
            }
            for row in rows
        ]

    def transitions(self, device_id, limit=100):

        self.validate_limit(limit)

        cursor = self.connection.execute("""
            SELECT *

            FROM trust_transitions

            WHERE device_id = ?

            ORDER BY transition_id DESC

            LIMIT ?
        """, (device_id, limit))

        columns = [
            item[0]
            for item in cursor.description
        ]

        return [
            dict(zip(columns, row))
            for row in cursor.fetchall()
        ]
