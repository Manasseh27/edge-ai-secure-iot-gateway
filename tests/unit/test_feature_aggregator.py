import math
import pytest

from gateway.features.aggregator import BehavioralAggregator
from gateway.features.schema import MODEL_FEATURES


def aggregator(device="IOT-001"):

    return BehavioralAggregator(
        device_id=device,
        window_start="2026-12-16T06:00:00Z",
        window_end="2026-12-16T06:01:00Z",
        window_seconds=60,
        capture_session="session-1"
    )


def delta(**overrides):

    data = {
        "event_id": "event-1",
        "session_id": "session-1",
        "flow_id": "flow-1",
        "source_device": "IOT-001",
        "destination_device": "IOT-005",
        "protocol": "udp",
        "orig_pkts": 100,
        "resp_pkts": 10,
        "orig_ip_bytes": 100000,
        "resp_ip_bytes": 1000,
        "baseline": False,
        "closed": False,
        "missing_counters": [],
        "counter_regressions": []
    }

    data.update(overrides)

    return data


def test_directional_source_accounting():

    engine = aggregator()

    engine.add_traffic(delta())

    result = engine.finalize()

    assert result.tx_bytes == 100000
    assert result.rx_bytes == 1000
    assert result.tx_packets == 100
    assert result.rx_packets == 10


def test_directional_destination_accounting():

    engine = aggregator("IOT-005")

    engine.add_traffic(delta())

    result = engine.finalize()

    assert result.tx_bytes == 1000
    assert result.rx_bytes == 100000
    assert result.tx_packets == 10
    assert result.rx_packets == 100


def test_unrelated_device_excluded():

    engine = aggregator("IOT-003")

    engine.add_traffic(delta())

    assert engine.finalize().total_bytes == 0


def test_duplicate_delta_excluded():

    engine = aggregator()

    engine.add_traffic(delta())
    engine.add_traffic(delta())

    assert engine.finalize().total_bytes == 101000


def test_capture_session_isolation():

    engine = aggregator()

    engine.add_traffic(
        delta(session_id="old-session")
    )

    assert engine.finalize().total_bytes == 0


def test_traffic_rates():

    engine = aggregator()

    engine.add_traffic(delta())

    result = engine.finalize()

    assert result.tx_bytes_per_second == pytest.approx(
        100000 / 60
    )

    assert result.packets_per_second == pytest.approx(
        110 / 60
    )


def test_average_packet_size():

    engine = aggregator()

    engine.add_traffic(delta())

    assert engine.finalize().average_ip_packet_size == (
        pytest.approx(101000 / 110)
    )


def test_protocol_ratios():

    engine = aggregator()

    engine.add_traffic(delta())

    engine.add_traffic(
        delta(
            event_id="event-2",
            flow_id="flow-2",
            protocol="tcp"
        )
    )

    result = engine.finalize()

    assert result.tcp_packet_ratio == 0.5
    assert result.udp_packet_ratio == 0.5
    assert result.protocol_diversity == 2


def test_unique_flows():

    engine = aggregator()

    engine.add_traffic(delta())

    engine.add_traffic(
        delta(event_id="event-2", closed=True)
    )

    result = engine.finalize()

    assert result.observed_flows == 1
    assert result.completed_flows == 1


def test_zero_traffic_safe():

    result = aggregator().finalize()

    assert result.total_bytes == 0
    assert result.average_ip_packet_size == 0
    assert result.packets_per_second == 0
    assert result.tx_rx_byte_ratio == 0


def test_missing_counter_quality():

    engine = aggregator()

    engine.add_traffic(
        delta(missing_counters=["resp_pkts"])
    )

    result = engine.finalize(
        complete_window=True,
        validated_session=True
    )

    assert result.quality_status == "degraded"
    assert not result.training_eligible


def test_counter_regression_quality():

    engine = aggregator()

    engine.add_traffic(
        delta(counter_regressions=["orig_pkts"])
    )

    result = engine.finalize(
        complete_window=True,
        validated_session=True
    )

    assert result.quality_status == "degraded"


def test_warmup_quality():

    result = aggregator().finalize(
        complete_window=False,
        validated_session=True
    )

    assert result.quality_status == "warming_up"


def test_insufficient_observations():

    result = aggregator().finalize(
        complete_window=True,
        validated_session=True
    )

    assert result.quality_status == "insufficient_data"


def test_candidate_feature_vector():

    engine = aggregator()

    for index in range(3):

        engine.add_traffic(
            delta(event_id=f"event-{index}")
        )

    result = engine.finalize(
        complete_window=True,
        validated_session=True
    )

    assert result.quality_status == "candidate"
    assert not result.training_eligible


def test_model_schema_size():

    assert len(MODEL_FEATURES) == 26
    assert len(set(MODEL_FEATURES)) == 26


def test_unqualified_training_blocked():

    result = aggregator().finalize()

    with pytest.raises(ValueError):

        result.model_vector()


def test_finite_direction_ratio():

    engine = aggregator()

    engine.add_traffic(
        delta(resp_ip_bytes=0)
    )

    assert math.isfinite(
        engine.finalize().tx_rx_byte_ratio
    )


def test_http_features():

    engine = aggregator()

    engine.add_event({
        "event_id": "http-1",
        "session_id": "session-1",
        "sensor": "zeek",
        "event_type": "http",
        "source": {
            "device_id": "IOT-001"
        },
        "destination": {
            "device_id": "IOT-005",
            "port": 8080
        },
        "attributes": {
            "method": "POST",
            "status_code": 404
        }
    })

    result = engine.finalize()

    assert result.http_requests == 1
    assert result.http_error_responses == 1
    assert result.http_method_diversity == 1
    assert result.unique_destination_ports == 1


def test_suricata_http_not_double_counted():

    engine = aggregator()

    engine.add_event({
        "event_id": "http-2",
        "sensor": "suricata",
        "event_type": "http",
        "source": {
            "device_id": "IOT-001"
        },
        "destination": {
            "device_id": "IOT-005"
        }
    })

    assert engine.finalize().http_requests == 0


def test_ids_alert_separate_from_model():

    engine = aggregator()

    engine.add_event({
        "event_id": "alert-1",
        "sensor": "suricata",
        "event_type": "alert",
        "source": {
            "device_id": "IOT-001"
        },
        "destination": {
            "device_id": "IOT-005"
        },
        "security": {
            "signature_id": 1000001
        }
    })

    result = engine.finalize()

    assert result.ids_alerts == 1
    assert result.unique_ids_signatures == 1
    assert "ids_alerts" not in MODEL_FEATURES
