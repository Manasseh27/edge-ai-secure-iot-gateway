import math

from datetime import datetime, timezone

from intelligence.training.baseline_boundary import (
    parse_timestamp
)


class RiskEngine:

    def __init__(self, configuration):

        self.configuration = configuration

        self.weights = configuration["weights"]

        expected = {
            "statistical",
            "invariants",
            "ids",
            "persistence"
        }

        if set(self.weights) != expected:
            raise ValueError("Invalid risk weight inventory")

        if any(
            not math.isfinite(value) or value < 0
            for value in self.weights.values()
        ):
            raise ValueError("Invalid risk weights")

        if not math.isclose(
            sum(self.weights.values()), 100
        ):
            raise ValueError("Risk weights must total 100")

        self.thresholds = configuration["thresholds"]

        limits = [
            self.thresholds["normal_max"],
            self.thresholds["elevated_max"],
            self.thresholds["suspicious_max"],
            self.thresholds["high_max"]
        ]

        if not 0 <= limits[0] < limits[1] < limits[2] < limits[3] < 100:
            raise ValueError("Invalid risk thresholds")

        persistence = configuration["persistence"]

        if not 0 < persistence["minimum_consecutive_windows"] <= persistence["maximum_consecutive_windows"]:
            raise ValueError("Invalid persistence limits")

        for name in (
            "invariant_saturation_count",
            "ids_saturation_count"
        ):
            if configuration["evidence"][name] <= 0:
                raise ValueError("Invalid evidence saturation")

    def classify(self, score):

        if score is None:
            return "unknown"

        if score <= self.thresholds["normal_max"]:
            return "normal"

        if score <= self.thresholds["elevated_max"]:
            return "elevated"

        if score <= self.thresholds["suspicious_max"]:
            return "suspicious"

        if score <= self.thresholds["high_max"]:
            return "high"

        return "critical"

    def evaluate(
        self,
        inference,
        consecutive_windows=0,
        now=None
    ):

        now = now or datetime.now(timezone.utc)

        result = {
            "device_id": inference["device_id"],
            "capture_session": inference["capture_session"],
            "window_end": inference["window_end"],
            "model_version": inference["model_version"],
            "model_manifest_sha256": inference[
                "model_manifest_sha256"
            ],
            "policy_version": self.configuration[
                "policy_version"
            ],
            "evaluated_at": now.isoformat(),
            "risk_score": None,
            "risk_level": "unknown",
            "assessment_status": "unavailable",
            "contributions": {},
            "reasons": [],
            "consecutive_anomalous_windows": (
                consecutive_windows
            ),
            "containment_candidate": False,
            "automatic_quarantine": False
        }

        age = (
            now - parse_timestamp(inference["window_end"])
        ).total_seconds()

        maximum_age = self.configuration[
            "processing"
        ]["maximum_observation_age_seconds"]

        if age < 0 or age > maximum_age:

            result["reasons"].append(
                "Observation outside freshness limit"
            )

            return result

        intelligence = inference.get("intelligence")

        if (
            inference.get("inference_status") != "scored"
            or intelligence is None
        ):

            result["reasons"].append(
                "AI intelligence unavailable"
            )

            return result

        percentile = float(
            intelligence["ensemble_percentile"]
        )

        if not math.isfinite(percentile) or not 0 <= percentile <= 100:

            result["reasons"].append(
                "Invalid ensemble percentile"
            )

            return result

        statistical_flag = intelligence[
            "statistical_anomaly"
        ]

        invariant_flag = intelligence[
            "invariant_anomaly"
        ]

        violations = intelligence[
            "invariant_details"
        ]["violation_count"]

        ids_alerts = inference.get("ids_alerts", 0)

        if (
            type(violations) is not int
            or violations < 0
            or type(ids_alerts) is not int
            or ids_alerts < 0
            or type(consecutive_windows) is not int
            or consecutive_windows < 0
        ):

            result["reasons"].append(
                "Invalid evidence counters"
            )

            return result

        statistical = 0.0
        invariants = 0.0
        ids = 0.0
        persistence = 0.0

        if statistical_flag:

            statistical = (
                self.weights["statistical"]
                * percentile / 100
            )

            result["reasons"].append(
                "Calibrated statistical anomaly"
            )

        if invariant_flag and violations > 0:

            saturation = self.configuration[
                "evidence"
            ]["invariant_saturation_count"]

            invariants = (
                self.weights["invariants"]
                * min(violations / saturation, 1)
            )

            result["reasons"].append(
                f"{violations} behavioral invariant violations"
            )

        if ids_alerts > 0:

            saturation = self.configuration[
                "evidence"
            ]["ids_saturation_count"]

            ids = (
                self.weights["ids"]
                * min(ids_alerts / saturation, 1)
            )

            result["reasons"].append(
                f"{ids_alerts} associated IDS alerts"
            )

        minimum = self.configuration[
            "persistence"
        ]["minimum_consecutive_windows"]

        maximum = self.configuration[
            "persistence"
        ]["maximum_consecutive_windows"]

        if (
            intelligence["anomaly_detected"]
            and consecutive_windows >= minimum
        ):

            persistence = (
                self.weights["persistence"]
                * min(consecutive_windows / maximum, 1)
            )

            result["reasons"].append(
                f"Anomaly persisted across "
                f"{consecutive_windows} consecutive windows"
            )

        contributions = {
            "statistical": round(statistical, 2),
            "invariants": round(invariants, 2),
            "ids": round(ids, 2),
            "persistence": round(persistence, 2)
        }

        score = round(
            min(100, sum(contributions.values())),
            2
        )

        level = self.classify(score)

        result.update({
            "risk_score": score,
            "risk_level": level,
            "assessment_status": "assessed",
            "contributions": contributions,
            "containment_candidate": bool(
                level == "critical"
                and statistical_flag
                and invariant_flag
                and ids_alerts > 0
                and consecutive_windows >= minimum
            )
        })

        if not result["reasons"]:

            result["reasons"].append(
                "No qualifying anomaly evidence"
            )

        return result
