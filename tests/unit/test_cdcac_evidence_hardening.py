from datetime import datetime, timedelta, timezone

import pytest

from intelligence.cdcac.evidence import EvidenceQualifier


NOW = datetime(
    2026, 12, 18, 10, 0,
    tzinfo=timezone.utc
)


def timestamp(seconds=0):

    return (
        NOW + timedelta(seconds=seconds)
    ).isoformat()


def flow(**overrides):

    event = {
        "event_id": "flow-1",
        "sensor": "zeek",
        "session_id": "zeek-session",
        "event_type": "flow_end",
        "timestamp": timestamp(),
        "protocol": "tcp",
        "source": {
            "device_id": "IOT-001",
            "port": 41000
        },
        "destination": {
            "device_id": "IOT-002",
            "port": 445
        },
        "metrics": {
            "duration": 60
        }
    }

    event.update(overrides)

    return event


def alert(**overrides):

    event = flow(
        event_id="alert-1",
        sensor="suricata",
        session_id="suricata-session",
        event_type="alert",
        timestamp=timestamp(40),
        security={
            "signature_id": 1000002
        }
    )

    event.update(overrides)

    return event


def qualify(event, alerts):

    return EvidenceQualifier().qualify(
        event,
        alerts,
        "zeek-session",
        "suricata-session"
    )


def test_long_connection_evidence():

    result = qualify(
        flow(),
        [alert()]
    )

    assert result is not None


def test_alert_timestamp_used():

    result = qualify(
        flow(),
        [alert()]
    )

    assert (
        result["communication"].timestamp
        == timestamp(40)
    )


@pytest.mark.parametrize(
    "seconds",
    [-10, 0, 30, 60, 70]
)
def test_valid_connection_interval(seconds):

    assert qualify(
        flow(),
        [alert(timestamp=timestamp(seconds))]
    ) is not None


@pytest.mark.parametrize(
    "seconds",
    [-11, 71, 120]
)
def test_outside_connection_interval(seconds):

    assert qualify(
        flow(),
        [alert(timestamp=timestamp(seconds))]
    ) is None


@pytest.mark.parametrize(
    "duration",
    [-1, True, "60", float("nan"), float("inf")]
)
def test_invalid_duration(duration):

    assert qualify(
        flow(metrics={"duration": duration}),
        [alert()]
    ) is None


@pytest.mark.parametrize(
    "value",
    [None, "", "invalid", "2026-12-18T10:00:00"]
)
def test_invalid_flow_timestamp(value):

    assert qualify(
        flow(timestamp=value),
        [alert()]
    ) is None


@pytest.mark.parametrize(
    "value",
    [None, "", "invalid", "2026-12-18T10:00:00"]
)
def test_invalid_alert_timestamp(value):

    assert qualify(
        flow(),
        [alert(timestamp=value)]
    ) is None


@pytest.mark.parametrize(
    "port",
    [-1, 65536, True, "445", None]
)
def test_invalid_ports(port):

    endpoint = {
        "device_id": "IOT-002",
        "port": port
    }

    assert qualify(
        flow(destination=endpoint),
        [alert(destination=endpoint)]
    ) is None


def test_malformed_alert_ignored():

    result = qualify(
        flow(),
        [None, "invalid", {}, alert()]
    )

    assert result is not None

    assert result["supporting_alert_ids"] == [
        "alert-1"
    ]


def test_malformed_endpoint_ignored():

    assert qualify(
        flow(source="invalid"),
        [alert()]
    ) is None


def test_malformed_security_ignored():

    assert qualify(
        flow(),
        [alert(security="invalid")]
    ) is None


def test_missing_event_identity():

    assert qualify(
        flow(event_id=None),
        [alert()]
    ) is None


def test_missing_alert_identity():

    assert qualify(
        flow(),
        [alert(event_id=None)]
    ) is None


def test_indexed_and_direct_matching_equivalent():

    qualifier = EvidenceQualifier()

    alerts = [
        alert(),
        alert(
            event_id="alert-2",
            timestamp=timestamp(45)
        )
    ]

    index = qualifier.build_alert_index(
        alerts,
        "suricata-session"
    )

    direct = qualifier.qualify(
        flow(),
        alerts,
        "zeek-session",
        "suricata-session"
    )

    indexed = qualifier.qualify_indexed(
        flow(),
        index,
        "zeek-session",
        "suricata-session"
    )

    assert direct == indexed


def test_earliest_alert_selected():

    result = qualify(
        flow(),
        [
            alert(
                event_id="alert-2",
                timestamp=timestamp(50)
            ),
            alert(
                event_id="alert-1",
                timestamp=timestamp(20)
            )
        ]
    )

    assert (
        result["communication"].timestamp
        == timestamp(20)
    )

    assert result["supporting_alert_ids"] == [
        "alert-1",
        "alert-2"
    ]


def test_cross_session_index_isolation():

    qualifier = EvidenceQualifier()

    index = qualifier.build_alert_index(
        [alert()],
        "suricata-session"
    )

    assert qualifier.qualify_indexed(
        flow(),
        index,
        "zeek-session",
        "different-session"
    ) is None


@pytest.mark.parametrize(
    "value",
    [0, -1, True, "10", float("nan"), float("inf")]
)
def test_invalid_tolerance(value):

    with pytest.raises(ValueError):

        EvidenceQualifier(
            maximum_time_difference=value
        )
