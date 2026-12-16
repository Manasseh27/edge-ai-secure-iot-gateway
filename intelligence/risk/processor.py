import json

from datetime import datetime, timezone

from intelligence.risk.engine import RiskEngine

from intelligence.risk.storage import RiskStorage

from intelligence.training.baseline_boundary import (
    parse_timestamp
)


class RiskProcessor:

    def __init__(self, connection, configuration):

        self.connection = connection

        self.configuration = configuration

        self.engine = RiskEngine(configuration)

        self.storage = RiskStorage(connection)

        self.policy_version = configuration[
            "policy_version"
        ]

        self.maximum_gap = configuration[
            "persistence"
        ]["maximum_window_gap_seconds"]

        self.maximum_streak = configuration[
            "persistence"
        ]["maximum_consecutive_windows"]

    def previous_assessment(self, inference):

        row = self.connection.execute("""
            SELECT payload
            FROM risk_results

            WHERE device_id = ?
              AND capture_session = ?
              AND model_version = ?
              AND model_manifest_sha256 = ?
              AND policy_version = ?
              AND window_end < ?

            ORDER BY window_end DESC

            LIMIT 1

        """, (
            inference["device_id"],
            inference["capture_session"],
            inference["model_version"],
            inference["model_manifest_sha256"],
            self.policy_version,
            inference["window_end"]
        )).fetchone()

        if row is None:
            return None

        return json.loads(row[0])

    def consecutive_windows(
        self,
        inference,
        previous
    ):

        intelligence = inference.get("intelligence")

        if (
            inference.get("inference_status") != "scored"
            or intelligence is None
            or not intelligence.get("anomaly_detected")
        ):

            return 0

        if previous is None:
            return 1

        if previous["assessment_status"] != "assessed":
            return 1

        gap = (
            parse_timestamp(inference["window_end"])
            - parse_timestamp(previous["window_end"])
        ).total_seconds()

        if not 0 < gap <= self.maximum_gap:
            return 1

        previous_count = previous[
            "consecutive_anomalous_windows"
        ]

        return min(
            previous_count + 1,
            self.maximum_streak
        )

    def process(self, inference, now=None):

        now = now or datetime.now(timezone.utc)

        previous = self.previous_assessment(
            inference
        )

        consecutive = self.consecutive_windows(
            inference,
            previous
        )

        result = self.engine.evaluate(
            inference,
            consecutive_windows=consecutive,
            now=now
        )

        if result["assessment_status"] != "assessed":

            result["consecutive_anomalous_windows"] = 0

        intelligence = inference.get("intelligence")

        result["evidence"] = {
            "inference_status": inference.get(
                "inference_status"
            ),
            "quality_status": inference.get(
                "quality_status"
            ),
            "ids_alerts": inference.get(
                "ids_alerts", 0
            ),
            "ensemble_percentile": None,
            "statistical_anomaly": None,
            "invariant_anomaly": None,
            "invariant_details": None,
            "model_percentiles": {},
            "reconstruction_explanations": []
        }

        if intelligence is not None:

            for name in (
                "ensemble_percentile",
                "statistical_anomaly",
                "invariant_anomaly",
                "invariant_details",
                "model_percentiles",
                "reconstruction_explanations"
            ):

                if name in intelligence:

                    result["evidence"][name] = (
                        intelligence[name]
                    )

        inserted = self.storage.insert(result)

        return result if inserted else None
