from copy import deepcopy

from simulation.scenarios.verify_positive_evidence import (
    verify_positive
)


MANIFEST = {
    "source_device": "IOT-001",
    "destination_device": "IOT-005",
    "destination_port": 445,
    "expected_signature": 1000002,
    "zeek_session": "zeek-test",
    "suricata_session": "suricata-test",
    "requests": [
        {
            "source_port": 40000,
            "started_at":
                "2026-12-19T10:00:00+00:00",
            "completed_at":
                "2026-12-19T10:00:02+00:00"
        }
    ]
}


def flow(**overrides):

    record = {
        "event_id": "flow-1",
        "sensor": "zeek",
        "event_type": "flow_end",
        "session_id": "zeek-test",
        "timestamp":
            "2026-12-19T10:00:01+00:00",
        "protocol": "tcp",
        "source": {
            "device_id": "IOT-001",
            "port": 40000
        },
        "destination": {
            "device_id": "IOT-005",
            "port": 445
        },
        "metrics": {
            "duration": 0.1
        }
    }

    record.update(overrides)

    return record


def alert(**overrides):

    record = flow(
        event_id="alert-1",
        sensor="suricata",
        event_type="alert",
        session_id="suricata-test",
        security={
            "signature_id": 1000002
        }
    )

    record.update(overrides)

    return record


def test_positive_evidence():

    result = verify_positive(
        MANIFEST, [flow()], [alert()]
    )

    assert result["passed"]

    assert result["qualified_communications"] == 1


def test_missing_flow():

    assert not verify_positive(
        MANIFEST, [], [alert()]
    )["passed"]


def test_missing_alert():

    assert not verify_positive(
        MANIFEST, [flow()], []
    )["passed"]


def test_wrong_signature():

    assert not verify_positive(
        MANIFEST,
        [flow()],
        [alert(security={"signature_id": 1000001})]
    )["passed"]


def test_wrong_source_port():

    assert not verify_positive(
        MANIFEST,
        [flow()],
        [alert(source={
            "device_id": "IOT-001",
            "port": 40001
        })]
    )["passed"]


def test_wrong_session():

    assert not verify_positive(
        MANIFEST,
        [flow()],
        [alert(session_id="old-session")]
    )["passed"]


def test_outside_request_interval():

    assert not verify_positive(
        MANIFEST,
        [flow()],
        [alert(timestamp=
            "2026-12-19T10:00:20+00:00")]
    )["passed"]


def test_duplicate_flow_rejected():

    assert not verify_positive(
        MANIFEST,
        [flow(), flow()],
        [alert()]
    )["passed"]


def test_provenance_preserved():

    result = verify_positive(
        MANIFEST, [flow()], [alert()]
    )

    evidence = result["connections"][0]["evidence"][0]

    assert evidence["supporting_alert_ids"] == [
        "alert-1"
    ]

    assert evidence["communication"]["evidence_id"] == (
        "flow-1"
    )


def test_empty_experiment_rejected():

    manifest = deepcopy(MANIFEST)

    manifest["requests"] = []

    assert not verify_positive(
        manifest, [], []
    )["passed"]


def test_reused_flow_evidence_rejected():

    manifest = deepcopy(MANIFEST)

    manifest["requests"].append(
        deepcopy(manifest["requests"][0])
    )

    result = verify_positive(
        manifest, [flow()], [alert()]
    )

    assert not result["unique_flow_evidence"]

    assert not result["passed"]
