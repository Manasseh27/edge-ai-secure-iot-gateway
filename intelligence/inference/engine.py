import math
import time

from datetime import datetime, timezone

import numpy as np

from gateway.features.schema import (
    MODEL_FEATURES,
    FEATURE_SCHEMA_VERSION
)

from intelligence.training.baseline_boundary import (
    parse_timestamp
)


class LiveInferenceEngine:

    def __init__(
        self,
        registry,
        maximum_age_seconds=30
    ):

        self.registry = registry

        self.maximum_age_seconds = maximum_age_seconds

    def qualify(self, vector, now=None):

        reasons = []

        now = now or datetime.now(timezone.utc)

        if vector.get("schema_version") != FEATURE_SCHEMA_VERSION:
            reasons.append("feature_schema_mismatch")

        if vector.get("device_id") not in self.registry.models:
            reasons.append("unknown_device")

        if vector.get("quality_status") != "candidate":
            reasons.append("insufficient_data_quality")

        if vector.get("window_seconds") != 60:
            reasons.append("invalid_window_duration")

        for field in (
            "missing_counter_observations",
            "counter_regression_observations"
        ):

            value = vector.get(field)

            if type(value) is not int or value != 0:
                reasons.append(field)

        observations = vector.get("traffic_observations")

        if type(observations) is not int or observations < 3:
            reasons.append("insufficient_observations")

        try:

            start = parse_timestamp(vector["window_start"])

            end = parse_timestamp(vector["window_end"])

            age = (now - end).total_seconds()

            if (end - start).total_seconds() != 60:
                reasons.append("invalid_window_boundaries")

            if age > self.maximum_age_seconds:
                reasons.append("stale_observation")

            if age < 0:
                reasons.append("future_observation")

        except (ValueError, TypeError, KeyError, AttributeError):

            reasons.append("invalid_timestamp")

        for name in MODEL_FEATURES:

            value = vector.get(name)

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
            ):

                reasons.append(f"invalid_feature:{name}")

            elif value < 0 and name != "tx_rx_byte_ratio":

                reasons.append(f"negative_feature:{name}")

        for name in ("tcp_packet_ratio", "udp_packet_ratio"):

            value = vector.get(name)

            if type(value) in (int, float) and not 0 <= value <= 1:

                reasons.append(f"invalid_ratio:{name}")

        return reasons

    def evaluate(self, vector, now=None):

        started = time.perf_counter()

        now = now or datetime.now(timezone.utc)

        reasons = self.qualify(vector, now)

        result = {
            "device_id": vector.get("device_id"),
            "window_start": vector.get("window_start"),
            "window_end": vector.get("window_end"),
            "capture_session": vector.get("capture_session"),
            "model_version": self.registry.version,
            "model_manifest_sha256": self.registry.manifest_hash,
            "evaluated_at": now.isoformat(),
            "quality_status": vector.get("quality_status"),
            "ids_alerts": vector.get("ids_alerts", 0),
            "inference_status": "skipped" if reasons else "scored",
            "rejection_reasons": reasons,
            "intelligence": None
        }

        if not reasons:

            matrix = np.asarray(
                [[vector[name] for name in MODEL_FEATURES]],
                dtype=np.float64
            )

            ensemble = self.registry.get(
                vector["device_id"]
            )

            result["intelligence"] = (
                ensemble.evaluate(matrix)[0]
            )

        result["inference_latency_ms"] = (
            time.perf_counter() - started
        ) * 1000

        return result
