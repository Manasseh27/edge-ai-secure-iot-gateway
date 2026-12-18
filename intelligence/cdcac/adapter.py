import hashlib
import json

from datetime import timedelta

from gateway.features.window_engine import utc_string

from intelligence.cdcac.schema import RiskObservation

from intelligence.cdcac.evidence import EvidenceQualifier


class LiveCorrelationAdapter:

    def __init__(self, connection, configuration):

        self.connection = connection

        self.configuration = configuration

        self.qualifier = EvidenceQualifier()

    @staticmethod
    def observation_id(row):

        identity = [
            row["device_id"],
            row["capture_session"],
            row["window_end"],
            row["model_version"],
            row["model_manifest_sha256"],
            row["policy_version"]
        ]

        return hashlib.sha256(
            json.dumps(
                identity,
                separators=(",", ":")
            ).encode()
        ).hexdigest()

    def load(
        self,
        zeek_session,
        suricata_session,
        model_version,
        manifest_hash,
        policy_version,
        now
    ):

        cutoff = utc_string(
            now - timedelta(
                seconds=self.configuration[
                    "processing"
                ]["history_seconds"]
            )
        )

        upper = utc_string(now)

        threshold = self.configuration[
            "correlation"
        ]["minimum_device_risk"]

        observations = []
        communications = []
        provenance = {}

        self.connection.execute("BEGIN")

        try:

            quality = self.connection.execute("""
                SELECT status
                FROM capture_quality
                WHERE sensor = 'zeek'
                  AND session_id = ?
            """, (zeek_session,)).fetchone()

            if not quality or quality[0] != "validated":

                return {
                    "status": "unverified_capture",
                    "observations": [],
                    "communications": [],
                    "provenance": {}
                }

            risk_rows = self.connection.execute("""
                SELECT *
                FROM risk_results
                WHERE capture_session = ?
                  AND model_version = ?
                  AND model_manifest_sha256 = ?
                  AND policy_version = ?
                  AND assessment_status = 'assessed'
                  AND risk_score > ?
                  AND window_end >= ?
                  AND window_end <= ?
                ORDER BY window_end, device_id
            """, (
                zeek_session,
                model_version,
                manifest_hash,
                policy_version,
                threshold,
                cutoff,
                upper
            )).fetchall()

            event_rows = self.connection.execute("""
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

            alert_rows = self.connection.execute("""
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

        finally:

            self.connection.rollback()

        for row in risk_rows:

            observations.append(
                RiskObservation(
                    observation_id=self.observation_id(row),
                    device_id=row["device_id"],
                    timestamp=row["window_end"],
                    risk_score=row["risk_score"],
                    capture_session=row["capture_session"]
                )
            )

        alerts = [
            json.loads(row[0])
            for row in alert_rows
        ]

        alert_index = self.qualifier.build_alert_index(
            alerts,
            suricata_session
        )

        for row in event_rows:

            event = json.loads(row[0])

            result = self.qualifier.qualify_indexed(
                event,
                alert_index,
                zeek_session,
                suricata_session
            )

            if result is None:
                continue

            communication = result["communication"]

            communications.append(communication)

            provenance[communication.evidence_id] = (
                result["supporting_alert_ids"]
            )

        return {
            "status": "available",
            "observations": observations,
            "communications": communications,
            "provenance": provenance
        }
