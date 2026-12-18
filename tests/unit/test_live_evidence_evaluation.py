import json

from simulation.scenarios.live_evidence_evaluation import (
    decode_records,
    evaluate_records
)


def flow(**overrides):

    event = {
        "event_id": "flow-1",
        "sensor": "zeek",
        "session_id": "zeek-test",
        "event_type": "flow_end",
        "timestamp": "2026-12-18T10:00:00+00:00",
        "protocol": "tcp",

        "source": {
            "device_id": "IOT-001",
            "port": 40000
        },

        "destination": {
            "device_id": "IOT-002",
            "port": 445
        },

        "metrics": {
            "duration": 2
        }
    }

    event.update(overrides)

    return event


def alert(**overrides):

    event = flow(
        event_id="alert-1",
        sensor="suricata",
        session_id="suricata-test",
        event_type="alert",

        security={
            "signature_id": 1000002
        }
    )

    event.update(overrides)

    return event


def evaluate(flows, alerts):

    return evaluate_records(
        flows,
        alerts,
        "zeek-test",
        "suricata-test"
    )


def test_empty_evaluation():

    result = evaluate([], [])

    assert result["completed_flows"] == 0

    assert result["qualified_communications"] == 0

    assert result["qualification_rate_percent"] is None


def test_normal_flow_without_alert():

    result = evaluate([flow()], [])

    assert result["qualified_communications"] == 0

    assert result["unqualified_flows"] == 1


def test_qualified_communication():

    result = evaluate(
        [flow()],
        [alert()]
    )

    assert result["qualified_communications"] == 1

    assert result["qualification_rate_percent"] == 100


def test_evidence_provenance():

    result = evaluate(
        [flow()],
        [alert()]
    )

    evidence = result["qualified_evidence"][0]

    assert evidence["communication"]["evidence_id"] == "flow-1"

    assert evidence["supporting_alert_ids"] == [
        "alert-1"
    ]


def test_unrelated_alert():

    result = evaluate(
        [flow()],
        [
            alert(
                destination={
                    "device_id": "IOT-003",
                    "port": 445
                }
            )
        ]
    )

    assert result["qualified_communications"] == 0


def test_generic_signature_excluded():

    result = evaluate(
        [flow()],
        [
            alert(
                security={
                    "signature_id": 1000001
                }
            )
        ]
    )

    assert result["qualified_communications"] == 0


def test_signature_distribution():

    result = evaluate(
        [flow()],
        [
            alert(),
            alert(event_id="alert-2")
        ]
    )

    assert result["signature_distribution"] == {
        "1000002": 2
    }


def test_unique_supporting_alerts():

    result = evaluate(
        [flow()],
        [alert(), alert()]
    )

    assert result["unique_supporting_alerts"] == 1


def test_wrong_capture_session():

    result = evaluate(
        [flow(session_id="old-session")],
        [alert()]
    )

    assert result["qualified_communications"] == 0


def test_malformed_json_records():

    rows = [
        (json.dumps(flow()),),
        ("invalid-json",),
        ("null",),
        ("[]",)
    ]

    records, malformed = decode_records(rows)

    assert len(records) == 1

    assert malformed == 3


def test_mixed_qualification():

    result = evaluate(
        [
            flow(),
            flow(
                event_id="flow-2",
                source={
                    "device_id": "IOT-004",
                    "port": 50000
                }
            )
        ],
        [alert()]
    )

    assert result["completed_flows"] == 2

    assert result["qualified_communications"] == 1

    assert result["unqualified_flows"] == 1

    assert result["qualification_rate_percent"] == 50
