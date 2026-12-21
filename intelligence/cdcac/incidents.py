import hashlib
import json
import math
import uuid

from datetime import datetime, timedelta, timezone


TRANSITIONS = {
    "open": {"acknowledged"},
    "acknowledged": {"investigating"},
    "investigating": {"resolved"},
    "resolved": {"closed", "investigating"},
    "closed": set()
}


def canonical_json(value):

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    )


def fingerprint(value):

    return hashlib.sha256(
        canonical_json(value).encode("utf-8")
    ).hexdigest()


def parse_timestamp(value):

    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if result.tzinfo is None:
        raise ValueError("Timezone-aware timestamp required")

    return result.astimezone(timezone.utc)


def utc_string(value):

    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def timestamp_now():

    return utc_string(datetime.now(timezone.utc))


def severity(score):

    if (
        type(score) not in (int, float)
        or not math.isfinite(score)
        or not 0 <= score <= 100
    ):
        raise ValueError("Invalid propagation score")

    if score >= 85:
        return "critical"

    if score >= 70:
        return "high"

    return "medium"


class IncidentConflictError(RuntimeError):
    pass


class IncidentStore:

    def __init__(self, connection, episode_gap_seconds=90):

        if (
            type(episode_gap_seconds) is not int
            or episode_gap_seconds <= 0
        ):
            raise ValueError("Invalid incident episode gap")

        self.connection = connection
        self.episode_gap_seconds = episode_gap_seconds

        self.initialize()

    def initialize(self):

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS security_incidents (
                incident_id TEXT PRIMARY KEY,
                scope_fingerprint TEXT NOT NULL,
                capture_session TEXT NOT NULL,
                suricata_session TEXT NOT NULL,
                algorithm_version TEXT NOT NULL,
                model_version TEXT NOT NULL,
                model_manifest_sha256 TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                device_path TEXT NOT NULL,

                status TEXT NOT NULL CHECK (
                    status IN (
                        'open',
                        'acknowledged',
                        'investigating',
                        'resolved',
                        'closed'
                    )
                ),

                severity TEXT NOT NULL CHECK (
                    severity IN (
                        'medium', 'high', 'critical'
                    )
                ),

                maximum_score REAL NOT NULL CHECK (
                    maximum_score BETWEEN 0 AND 100
                ),

                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                candidate_count INTEGER NOT NULL DEFAULT 1
                    CHECK (candidate_count >= 1),

                revision INTEGER NOT NULL DEFAULT 1
                    CHECK (revision >= 1)
            );

            CREATE INDEX IF NOT EXISTS
                idx_incident_scope_time
            ON security_incidents (
                scope_fingerprint,
                last_seen
            );

            CREATE INDEX IF NOT EXISTS
                idx_incident_status_severity
            ON security_incidents (
                status,
                severity,
                updated_at
            );

            CREATE TABLE IF NOT EXISTS incident_candidates (
                candidate_fingerprint TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                propagation_score REAL NOT NULL,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL,

                FOREIGN KEY (incident_id)
                    REFERENCES security_incidents(incident_id),

                FOREIGN KEY (snapshot_id)
                    REFERENCES cdcac_snapshots(snapshot_id)
            );

            CREATE INDEX IF NOT EXISTS
                idx_incident_candidate_history
            ON incident_candidates (
                incident_id,
                created_at
            );

            CREATE TABLE IF NOT EXISTS incident_audit_log (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT,
                reason TEXT NOT NULL,
                metadata TEXT NOT NULL,
                created_at TEXT NOT NULL,

                FOREIGN KEY (incident_id)
                    REFERENCES security_incidents(incident_id)
            );

            CREATE INDEX IF NOT EXISTS
                idx_incident_audit_history
            ON incident_audit_log (
                incident_id,
                audit_id
            );

            CREATE TRIGGER IF NOT EXISTS
                prevent_incident_audit_update
            BEFORE UPDATE ON incident_audit_log
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Incident audit records are append-only'
                );
            END;

            CREATE TRIGGER IF NOT EXISTS
                prevent_incident_audit_delete
            BEFORE DELETE ON incident_audit_log
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Incident audit records are append-only'
                );
            END;
        """)

        self.connection.commit()

    def require_transaction(self):

        if not self.connection.in_transaction:
            raise RuntimeError(
                "Incident write requires an active transaction"
            )

    def audit(
        self,
        incident_id,
        action,
        actor,
        previous_status,
        new_status,
        reason,
        metadata
    ):

        self.require_transaction()

        self.connection.execute("""
            INSERT INTO incident_audit_log (
                incident_id,
                action,
                actor,
                previous_status,
                new_status,
                reason,
                metadata,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            incident_id,
            action,
            actor,
            previous_status,
            new_status,
            reason,
            canonical_json(metadata),
            timestamp_now()
        ))

    @staticmethod
    def validate_candidate(snapshot, chain, evidence):

        if chain.get("alert_candidate") is not True:
            raise ValueError("Chain is not an alert candidate")

        observation_ids = list(chain["observation_ids"])
        device_ids = list(chain["device_ids"])
        evidence_ids = list(chain["evidence_ids"])

        if (
            len(device_ids) < 3
            or len(set(device_ids)) != len(device_ids)
            or len(observation_ids) != len(device_ids)
            or len(set(observation_ids)) != len(observation_ids)
            or chain["depth"] != len(device_ids)
            or not evidence_ids
            or len(set(evidence_ids)) != len(evidence_ids)
        ):
            raise ValueError("Invalid incident chain structure")

        captures = {
            item.observation_id: item
            for item in evidence["observations"]
        }

        communications = {
            item.evidence_id: item
            for item in evidence["communications"]
        }

        observations = []
        qualified = []

        for observation_id, device_id in zip(
            observation_ids, device_ids
        ):

            item = captures.get(observation_id)

            if (
                item is None
                or item.device_id != device_id
                or item.capture_session != snapshot["capture_session"]
            ):
                raise ValueError("Invalid risk provenance")

            parse_timestamp(item.timestamp)

            observations.append(item.to_dict())

        times = [
            parse_timestamp(item["timestamp"])
            for item in observations
        ]

        if any(
            later <= earlier
            for earlier, later in zip(times, times[1:])
        ):
            raise ValueError("Invalid incident temporal ordering")

        for evidence_id in evidence_ids:

            item = communications.get(evidence_id)

            supporting = evidence["provenance"].get(
                evidence_id
            )

            if (
                item is None
                or item.capture_session != snapshot["capture_session"]
                or item.protocol_evidence is not True
                or not supporting
            ):
                raise ValueError("Invalid communication provenance")

            qualified.append({
                "communication": item.to_dict(),
                "supporting_alert_ids": sorted(set(supporting))
            })

        # Every graph edge must have qualifying communication.
        for index in range(len(device_ids) - 1):

            earlier = device_ids[index]
            later = device_ids[index + 1]

            matched = any(
                item["communication"]["source_device"] == later
                and item["communication"]["destination_device"] == earlier
                and times[index] <= parse_timestamp(
                    item["communication"]["timestamp"]
                ) <= times[index + 1]
                for item in qualified
            )

            if not matched:
                raise ValueError("Missing incident edge evidence")

        score = chain["propagation_score"]

        severity(score)

        return {
            "device_ids": device_ids,
            "observation_ids": observation_ids,
            "evidence_ids": sorted(evidence_ids),
            "observations": observations,
            "communications": qualified,
            "first_seen": utc_string(times[0]),
            "last_seen": utc_string(times[-1]),
            "score": score,
            "chain": chain
        }

    def ingest_candidate(
        self,
        snapshot,
        chain,
        evidence,
        identity
    ):

        self.require_transaction()

        candidate = self.validate_candidate(
            snapshot, chain, evidence
        )

        scope = {
            "capture_session": snapshot["capture_session"],
            "suricata_session": snapshot["suricata_session"],
            "algorithm_version": snapshot["algorithm_version"],
            "model_version": identity["model_version"],
            "model_manifest_sha256":
                identity["model_manifest_sha256"],
            "policy_version": identity["policy_version"],
            "device_path": candidate["device_ids"]
        }

        scope_hash = fingerprint(scope)

        candidate_id = fingerprint({
            "scope": scope,
            "observations": candidate["observation_ids"],
            "evidence": candidate["evidence_ids"]
        })

        existing = self.connection.execute("""
            SELECT incident_id
            FROM incident_candidates
            WHERE candidate_fingerprint = ?
        """, (candidate_id,)).fetchone()

        if existing:
            return "duplicate"

        gap = timedelta(
            seconds=self.episode_gap_seconds
        )

        lower = utc_string(
            parse_timestamp(candidate["first_seen"]) - gap
        )

        upper = utc_string(
            parse_timestamp(candidate["last_seen"]) + gap
        )

        incident = self.connection.execute("""
            SELECT incident_id,
                   status,
                   maximum_score,
                   first_seen,
                   last_seen
            FROM security_incidents
            WHERE scope_fingerprint = ?
              AND status IN (
                  'open',
                  'acknowledged',
                  'investigating'
              )
              AND last_seen >= ?
              AND first_seen <= ?
            ORDER BY last_seen DESC, incident_id
            LIMIT 1
        """, (
            scope_hash,
            lower,
            upper
        )).fetchone()

        current_time = timestamp_now()

        if incident is None:

            incident_id = str(uuid.uuid4())

            self.connection.execute("""
                INSERT INTO security_incidents (
                    incident_id,
                    scope_fingerprint,
                    capture_session,
                    suricata_session,
                    algorithm_version,
                    model_version,
                    model_manifest_sha256,
                    policy_version,
                    device_path,
                    status,
                    severity,
                    maximum_score,
                    first_seen,
                    last_seen,
                    created_at,
                    updated_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, 'open', ?, ?, ?, ?, ?, ?
                )
            """, (
                incident_id,
                scope_hash,
                scope["capture_session"],
                scope["suricata_session"],
                scope["algorithm_version"],
                scope["model_version"],
                scope["model_manifest_sha256"],
                scope["policy_version"],
                canonical_json(scope["device_path"]),
                severity(candidate["score"]),
                candidate["score"],
                candidate["first_seen"],
                candidate["last_seen"],
                current_time,
                current_time
            ))

            action = "created"
            previous_status = None
            current_status = "open"

        else:

            incident_id = incident[0]
            previous_status = incident[1]
            current_status = incident[1]

            peak = max(
                incident[2], candidate["score"]
            )

            self.connection.execute("""
                UPDATE security_incidents
                SET maximum_score = ?,
                    severity = ?,
                    first_seen = ?,
                    last_seen = ?,
                    updated_at = ?,
                    candidate_count = candidate_count + 1,
                    revision = revision + 1
                WHERE incident_id = ?
            """, (
                peak,
                severity(peak),
                min(incident[3], candidate["first_seen"]),
                max(incident[4], candidate["last_seen"]),
                current_time,
                incident_id
            ))

            action = "consolidated"

        self.connection.execute("""
            INSERT INTO incident_candidates (
                candidate_fingerprint,
                incident_id,
                snapshot_id,
                first_seen,
                last_seen,
                propagation_score,
                payload,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            candidate_id,
            incident_id,
            snapshot["snapshot_id"],
            candidate["first_seen"],
            candidate["last_seen"],
            candidate["score"],
            canonical_json(candidate),
            current_time
        ))

        self.audit(
            incident_id,
            action,
            "cdcac-worker",
            previous_status,
            current_status,
            "Qualified CDCAC correlation evidence",
            {
                "snapshot_id": snapshot["snapshot_id"],
                "candidate_fingerprint": candidate_id,
                "propagation_score": candidate["score"]
            }
        )

        return action

    def ingest_snapshot(self, snapshot, evidence, identity):

        self.require_transaction()

        statistics = {
            "created": 0,
            "consolidated": 0,
            "duplicate": 0
        }

        if (
            snapshot["status"] != "available"
            or evidence["status"] != "available"
        ):
            return statistics

        count = snapshot["alert_candidate_count"]

        if count == 0:
            return statistics

        persisted = self.connection.execute("""
            SELECT capture_session, suricata_session
            FROM cdcac_snapshots
            WHERE snapshot_id = ?
        """, (snapshot["snapshot_id"],)).fetchone()

        if (
            persisted is None
            or persisted[0] != snapshot["capture_session"]
            or persisted[1] != snapshot["suricata_session"]
        ):
            raise ValueError("Source snapshot is not persisted")

        candidates = [
            chain for chain in snapshot["chains"]
            if chain.get("alert_candidate") is True
        ]

        if len(candidates) != count:
            raise ValueError("Alert candidate count mismatch")

        for chain in candidates:

            result = self.ingest_candidate(
                snapshot,
                chain,
                evidence,
                identity
            )

            statistics[result] += 1

        return statistics

    def transition(
        self,
        incident_id,
        target,
        actor,
        reason,
        expected_revision
    ):

        self.require_transaction()

        if (
            not isinstance(actor, str)
            or not actor.strip()
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            raise ValueError("Actor and reason are required")

        row = self.connection.execute("""
            SELECT status, revision
            FROM security_incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        if row is None:
            raise KeyError("Incident not found")

        previous, revision = row

        if expected_revision != revision:
            raise IncidentConflictError(
                "Incident revision conflict"
            )

        if target not in TRANSITIONS[previous]:
            raise ValueError(
                f"Invalid transition: {previous} -> {target}"
            )

        cursor = self.connection.execute("""
            UPDATE security_incidents
            SET status = ?,
                updated_at = ?,
                revision = revision + 1
            WHERE incident_id = ?
              AND revision = ?
        """, (
            target,
            timestamp_now(),
            incident_id,
            expected_revision
        ))

        if cursor.rowcount != 1:
            raise IncidentConflictError(
                "Incident was concurrently modified"
            )

        self.audit(
            incident_id,
            "status_changed",
            actor.strip(),
            previous,
            target,
            reason.strip(),
            {
                "previous_revision": revision,
                "new_revision": revision + 1
            }
        )

        return revision + 1
