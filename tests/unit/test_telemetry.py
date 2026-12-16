import pytest

from gateway.telemetry.schema import (
    normalize_timestamp,
    generate_event_id
)

from gateway.telemetry.registry import DeviceRegistry

from gateway.telemetry.normalizer import (
    TelemetryNormalizer
)


@pytest.fixture
def normalizer():
    return TelemetryNormalizer()


def test_epoch_timestamp():
    assert normalize_timestamp(0) == (
        "1970-01-01T00:00:00.000000Z"
    )


def test_timezone_conversion():
    assert normalize_timestamp(
        "2026-12-16T10:00:00+05:30"
    ) == "2026-12-16T04:30:00.000000Z"


def test_naive_timestamp_rejected():
    with pytest.raises(ValueError):
        normalize_timestamp(
            "2026-12-16T10:00:00"
        )


def test_event_id_deterministic():

    first = generate_event_id(
        "zeek", "conn", "session-1",
        {"a": 1, "b": 2}
    )

    second = generate_event_id(
        "zeek", "conn", "session-1",
        {"b": 2, "a": 1}
    )

    assert first == second


def test_event_id_session_isolation():

    first = generate_event_id(
        "zeek", "conn", "session-1",
        {"uid": "C123"}
    )

    second = generate_event_id(
        "zeek", "conn", "session-2",
        {"uid": "C123"}
    )

    assert first != second


def test_registry_contains_five_devices():
    assert len(DeviceRegistry()) == 5


def test_camera_attribution():

    endpoint = DeviceRegistry().endpoint(
        "10.10.10.11", 5000
    )

    assert endpoint.device_id == "IOT-001"
    assert endpoint.port == 5000


def test_unknown_device_attribution():

    endpoint = DeviceRegistry().endpoint(
        "10.10.10.99", 8080
    )

    assert endpoint.device_id is None
    assert endpoint.ip == "10.10.10.99"


def test_invalid_port_rejected():

    with pytest.raises(ValueError):
        DeviceRegistry().endpoint(
            "10.10.10.11", 70000
        )


def test_zeek_connection_normalization(
    normalizer
):

    event = normalizer.normalize(
        "zeek",
        "conn",
        "session-1",
        {
            "ts": 1760000000.0,
            "uid": "C123",
            "id.orig_h": "10.10.10.11",
            "id.orig_p": 55555,
            "id.resp_h": "10.10.10.15",
            "id.resp_p": 5000,
            "proto": "udp",
            "orig_pkts": 40,
            "orig_ip_bytes": 44000
        }
    )

    assert event.event_type == "flow_end"
    assert event.source.device_id == "IOT-001"
    assert event.destination.device_id == "IOT-005"
    assert event.metrics["orig_pkts"] == 40
    assert event.attributes["accounting_source"]
    assert event.attributes["counter_mode"] == (
        "cumulative"
    )


def test_zeek_periodic_flow(normalizer):

    event = normalizer.normalize(
        "zeek",
        "iot_flow_stats",
        "session-1",
        {
            "ts": 1760000000.0,
            "uid": "C123",
            "orig_pkts": 20
        }
    )

    assert event.event_type == "flow_update"
    assert event.metrics["orig_pkts"] == 20


def test_suricata_alert_normalization(
    normalizer
):

    event = normalizer.normalize(
        "suricata",
        "eve",
        "session-1",
        {
            "timestamp": (
                "2026-12-16T10:00:00+0530"
            ),
            "event_type": "alert",
            "src_ip": "10.10.10.11",
            "dest_ip": "10.10.10.15",
            "proto": "TCP",
            "flow_id": 123456,
            "alert": {
                "signature_id": 1000001,
                "signature": "Validation event",
                "severity": 3
            }
        }
    )

    assert event.event_type == "alert"
    assert event.protocol == "tcp"
    assert event.flow_id == "123456"
    assert event.security["signature_id"] == 1000001
    assert event.source.device_id == "IOT-001"


def test_suricata_not_primary_accounting(
    normalizer
):

    event = normalizer.normalize(
        "suricata",
        "eve",
        "session-1",
        {
            "timestamp": (
                "2026-12-16T04:30:00Z"
            ),
            "event_type": "flow",
            "flow": {
                "bytes_toserver": 5000
            }
        }
    )

    assert event.metrics["bytes_toserver"] == 5000
    assert not event.attributes["accounting_source"]


def test_unsupported_sensor(normalizer):

    with pytest.raises(ValueError):
        normalizer.normalize(
            "unknown", "conn", "session-1", {}
        )


def test_event_json_serialization(normalizer):

    event = normalizer.normalize(
        "zeek",
        "http",
        "session-1",
        {
            "ts": 1760000000.0,
            "method": "POST",
            "status_code": 200
        }
    )

    assert '"schema_version":"1.0"' in (
        event.to_json()
    )
