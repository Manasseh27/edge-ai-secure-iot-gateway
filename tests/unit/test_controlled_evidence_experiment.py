from simulation.scenarios.verify_controlled_evidence import (
    verify_experiment
)


MANIFEST = {
    "source_device": "IOT-001",
    "destination_device": "IOT-005",
    "expected_signature": 1000001,
    "zeek_session": "zeek-test",
    "suricata_session": "suricata-test"
}


def flow(**overrides):

    event = {
        "event_id": "flow-1",
        "sensor": "zeek",
        "event_type": "flow_end",
        "session_id": "zeek-test",
        "timestamp": "2026-12-18T10:00:00+00:00",
        "protocol": "tcp",
        "source": {
            "device_id": "IOT-001",
            "port": 40000
        },
        "destination": {
            "device_id": "IOT-005",
            "port": 8080
        },
        "metrics": {
            "duration": 1
        }
    }

    event.update(overrides)

    return event


def alert(**overrides):

    event = flow(
        event_id="alert-1",
        sensor="suricata",
        event_type="alert",
        session_id="suricata-test",
        security={
            "signature_id": 1000001
        }
    )

    event.update(overrides)

    return event


def test_successful_negative_control():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        [alert()]
    )

    assert result["passed"]

    assert result["qualified_communication_count"] == 0


def test_missing_flow_fails():

    result = verify_experiment(
        MANIFEST,
        [],
        [alert()]
    )

    assert not result["passed"]


def test_missing_alert_fails():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        []
    )

    assert not result["passed"]


def test_wrong_signature_fails():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        [
            alert(
                security={
                    "signature_id": 1000002
                }
            )
        ]
    )

    assert not result["passed"]


def test_wrong_session_fails():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        [
            alert(
                session_id="old-session"
            )
        ]
    )

    assert not result["passed"]


def test_unrelated_device_fails():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        [
            alert(
                source={
                    "device_id": "IOT-004",
                    "port": 40000
                }
            )
        ]
    )

    assert not result["passed"]


def test_evidence_identifiers_preserved():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        [alert()]
    )

    assert result["flow_event_ids"] == ["flow-1"]

    assert result["alert_event_ids"] == ["alert-1"]


def test_wrong_destination_port_fails():

    result = verify_experiment(
        MANIFEST,
        [flow()],
        [
            alert(
                destination={
                    "device_id": "IOT-005",
                    "port": 9090
                }
            )
        ]
    )

    assert not result["passed"]
