import math

from gateway.features.schema import (
    MODEL_FEATURES,
    FEATURE_SCHEMA_VERSION
)

from intelligence.training.baseline_boundary import (
    parse_timestamp
)


def qualify_vector(vector, boundary):

    reasons = []

    if vector.get("schema_version") != FEATURE_SCHEMA_VERSION:
        reasons.append("schema_mismatch")

    if vector.get("capture_session") != boundary["capture_session"]:
        reasons.append("capture_session_mismatch")

    if vector.get("quality_status") != "candidate":
        reasons.append("quality_not_candidate")

    try:

        start = parse_timestamp(vector["window_start"])
        end = parse_timestamp(vector["window_end"])

        correction = parse_timestamp(
            boundary["accounting_corrected_at"]
        )

        collection_start = parse_timestamp(
            boundary["collection_started_at"]
        )

        if start < correction:
            reasons.append("pre_correction_window")

        if start < collection_start:
            reasons.append("pre_collection_window")

        if (end - start).total_seconds() != 60:
            reasons.append("invalid_window_duration")

    except (KeyError, ValueError, TypeError):

        reasons.append("invalid_timestamp")

    if vector.get("window_seconds") != 60:
        reasons.append("invalid_window_configuration")

    if vector.get("missing_counter_observations", 0) > 0:
        reasons.append("missing_counters")

    if vector.get("counter_regression_observations", 0) > 0:
        reasons.append("counter_regressions")

    if vector.get("traffic_observations", 0) < 3:
        reasons.append("insufficient_observations")

    if vector.get("ids_alerts", 0) > 0:
        reasons.append("ids_alert_present")

    if (
        vector.get("http_requests", 0) > 0
        and vector.get("total_packets", 0) == 0
    ):
        reasons.append("http_without_packets")

    if vector.get("total_bytes") != (
        vector.get("tx_bytes", 0)
        + vector.get("rx_bytes", 0)
    ):
        reasons.append("inconsistent_byte_totals")

    if vector.get("total_packets") != (
        vector.get("tx_packets", 0)
        + vector.get("rx_packets", 0)
    ):
        reasons.append("inconsistent_packet_totals")

    for feature in MODEL_FEATURES:

        value = vector.get(feature)

        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
        ):

            reasons.append(f"invalid_feature:{feature}")
            continue

        if feature != "tx_rx_byte_ratio" and value < 0:

            reasons.append(f"negative_feature:{feature}")

    for feature in (
        "tcp_packet_ratio",
        "udp_packet_ratio"
    ):

        value = vector.get(feature)

        if (
            type(value) in (int, float)
            and not 0 <= value <= 1
        ):

            reasons.append(f"invalid_ratio:{feature}")

    return not reasons, reasons
