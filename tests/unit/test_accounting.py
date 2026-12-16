import pytest

from gateway.features.accounting import (
    FlowAccounting
)

from gateway.telemetry.normalizer import (
    TelemetryNormalizer
)


NORMALIZER = TelemetryNormalizer()


def flow(
    packets,
    byte_count,
    timestamp=1797395919.0,
    stream="iot_flow_stats",
    session="session-1",
    uid="camera-flow"
):

    return NORMALIZER.normalize(

        "zeek",

        stream,

        session,

        {
            "ts": timestamp,
            "uid": uid,

            "id.orig_h": "10.10.10.11",
            "id.orig_p": 55555,

            "id.resp_h": "10.10.10.15",
            "id.resp_p": 5000,

            "proto": "udp",

            "orig_pkts": packets,
            "resp_pkts": 0,

            "orig_ip_bytes": byte_count,
            "resp_ip_bytes": 0
        }
    )


def test_first_observation_baseline():

    engine = FlowAccounting()

    result = engine.process(
        flow(30, 33786)
    )

    assert result.baseline

    assert result.orig_pkts == 0

    assert result.orig_ip_bytes == 0


def test_actual_camera_counter_progression():

    engine = FlowAccounting()

    observations = [
        (30, 33786),
        (70, 79019),
        (102, 115728),
        (134, 152284),
        (166, 187963)
    ]

    results = [

        engine.process(
            flow(
                packets,
                byte_count,
                timestamp=1797395919 + index * 5
            )
        )

        for index, (packets, byte_count)
        in enumerate(observations)
    ]

    assert sum(
        item.orig_pkts for item in results
    ) == 136

    assert sum(
        item.orig_ip_bytes for item in results
    ) == 154177


def test_duplicate_counters():

    engine = FlowAccounting()

    engine.process(flow(30, 33786))

    result = engine.process(
        flow(30, 33786)
    )

    assert result.orig_pkts == 0

    assert result.orig_ip_bytes == 0


def test_counter_regression():

    engine = FlowAccounting()

    engine.process(flow(100, 100000))

    result = engine.process(
        flow(80, 80000)
    )

    assert result.orig_pkts == 0

    assert result.orig_ip_bytes == 0

    assert "orig_pkts" in (
        result.counter_regressions
    )


def test_high_water_mark_preserved():

    engine = FlowAccounting()

    engine.process(flow(100, 100000))

    engine.process(flow(80, 80000))

    result = engine.process(
        flow(120, 120000)
    )

    assert result.orig_pkts == 20

    assert result.orig_ip_bytes == 20000


def test_final_connection_increment():

    engine = FlowAccounting()

    engine.process(flow(100, 100000))

    result = engine.process(
        flow(
            120,
            120000,
            stream="conn"
        )
    )

    assert result.orig_pkts == 20

    assert result.orig_ip_bytes == 20000

    assert result.closed


def test_closed_flow_not_counted_again():

    engine = FlowAccounting()

    engine.process(flow(100, 100000))

    engine.process(
        flow(
            120,
            120000,
            stream="conn"
        )
    )

    assert engine.process(
        flow(120, 120000)
    ) is None


def test_capture_session_isolation():

    engine = FlowAccounting()

    engine.process(
        flow(100, 100000)
    )

    result = engine.process(
        flow(
            10,
            10000,
            session="session-2"
        )
    )

    assert result.baseline

    assert result.orig_pkts == 0


def test_independent_flows():

    engine = FlowAccounting()

    engine.process(
        flow(100, 100000)
    )

    result = engine.process(
        flow(
            20,
            20000,
            uid="another-flow"
        )
    )

    assert result.baseline


def test_device_attribution():

    engine = FlowAccounting()

    result = engine.process(
        flow(30, 33786)
    )

    assert result.source_device == "IOT-001"

    assert result.destination_device == "IOT-005"


def test_suricata_excluded():

    event = NORMALIZER.normalize(

        "suricata",
        "eve",
        "session-1",

        {
            "timestamp": "2026-12-16T04:30:00Z",
            "event_type": "flow",
            "flow": {
                "bytes_toserver": 50000
            }
        }
    )

    assert FlowAccounting().process(
        event
    ) is None


def test_application_events_excluded():

    event = NORMALIZER.normalize(

        "zeek",
        "http",
        "session-1",

        {
            "ts": 1797395919,
            "uid": "camera-flow",
            "method": "POST"
        }
    )

    assert FlowAccounting().process(
        event
    ) is None
