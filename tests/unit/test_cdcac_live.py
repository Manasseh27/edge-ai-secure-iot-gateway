import sqlite3

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from intelligence.cdcac.evidence import EvidenceQualifier

from intelligence.cdcac.processor import CorrelationProcessor

from intelligence.cdcac.storage import CorrelationStorage

from intelligence.cdcac.schema import (
    RiskObservation,
    CommunicationEvidence
)


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 16, 8, 0,
    tzinfo=timezone.utc
)


def ts(seconds=0):

    return (
        NOW + timedelta(seconds=seconds)
    ).isoformat()


def flow(**overrides):

    result = {
        "event_id": "flow-1",
        "sensor": "zeek",
        "session_id": "zeek-session",
        "event_type": "flow_end",
        "timestamp": ts(),
        "protocol": "tcp",
        "source": {
            "device_id": "IOT-002",
            "port": 40000
        },
        "destination": {
            "device_id": "IOT-001",
            "port": 8080
        }
    }

    result.update(overrides)

    return result


def alert(**overrides):

    result = flow(
        event_id="alert-1",
        sensor="suricata",
        session_id="suricata-session",
        event_type="alert",
        security={
            "signature_id": 1000004
        }
    )

    result.update(overrides)

    return result


def qualify(event, alerts):

    return EvidenceQualifier().qualify(
        event,
        alerts,
        "zeek-session",
        "suricata-session"
    )


def test_matching_evidence():

    result = qualify(flow(), [alert()])

    assert result is not None

    assert result["communication"].protocol_evidence

    assert result["supporting_alert_ids"] == [
        "alert-1"
    ]


def test_no_alert_rejected():

    assert qualify(flow(), []) is None


def test_generic_test_signature_rejected():

    assert qualify(
        flow(),
        [alert(security={"signature_id": 1000001})]
    ) is None


def test_wrong_alert_session_rejected():

    assert qualify(
        flow(),
        [alert(session_id="old-session")]
    ) is None


def test_wrong_flow_session_rejected():

    assert qualify(
        flow(session_id="old-session"),
        [alert()]
    ) is None


def test_protocol_mismatch_rejected():

    assert qualify(
        flow(),
        [alert(protocol="udp")]
    ) is None


def test_timestamp_mismatch_rejected():

    assert qualify(
        flow(),
        [alert(timestamp=ts(30))]
    ) is None


def test_destination_mismatch_rejected():

    assert qualify(
        flow(),
        [alert(destination={
            "device_id": "IOT-003",
            "port": 8080
        })]
    ) is None


def test_port_mismatch_rejected():

    assert qualify(
        flow(),
        [alert(destination={
            "device_id": "IOT-001",
            "port": 9999
        })]
    ) is None


def test_unknown_endpoint_rejected():

    assert qualify(
        flow(source={}),
        [alert()]
    ) is None


def test_self_communication_rejected():

    assert qualify(
        flow(source={
            "device_id": "IOT-001",
            "port": 40000
        }),
        [alert()]
    ) is None


def test_duplicate_alert_deduplicated():

    result = qualify(
        flow(),
        [alert(), alert()]
    )

    assert len(result["supporting_alert_ids"]) == 1


@pytest.fixture
def processor():

    configuration = yaml.safe_load(
        (ROOT / "config/cdcac.yaml").read_text()
    )["cdcac"]

    return CorrelationProcessor(configuration)


def empty_evidence():

    return {
        "status": "available",
        "observations": [],
        "communications": [],
        "provenance": {}
    }


def test_empty_snapshot(processor):

    snapshot = processor.process(
        empty_evidence(),
        "zeek-session",
        "suricata-session",
        NOW
    )

    assert snapshot["node_count"] == 0

    assert snapshot["chain_count"] == 0

    assert snapshot["maximum_propagation_score"] is None


def test_snapshot_storage(processor):

    connection = sqlite3.connect(":memory:")

    storage = CorrelationStorage(connection)

    snapshot = processor.process(
        empty_evidence(),
        "zeek-session",
        "suricata-session",
        NOW
    )

    assert storage.insert(snapshot)

    assert not storage.insert(snapshot)

    connection.close()


def test_snapshot_preserves_chain(processor):

    evidence = empty_evidence()

    evidence["observations"] = [
        RiskObservation(
            "A", "IOT-001", ts(0), 75, "zeek-session"
        ),
        RiskObservation(
            "B", "IOT-002", ts(20), 80, "zeek-session"
        ),
        RiskObservation(
            "C", "IOT-003", ts(40), 85, "zeek-session"
        )
    ]

    evidence["communications"] = [
        CommunicationEvidence(
            "E1",
            "IOT-002",
            "IOT-001",
            ts(10),
            "tcp",
            "zeek-session",
            True
        ),
        CommunicationEvidence(
            "E2",
            "IOT-003",
            "IOT-002",
            ts(30),
            "tcp",
            "zeek-session",
            True
        )
    ]

    evidence["provenance"] = {
        "E1": ["ALERT-1"],
        "E2": ["ALERT-2"]
    }

    snapshot = processor.process(
        evidence,
        "zeek-session",
        "suricata-session",
        NOW + timedelta(seconds=50)
    )

    assert snapshot["node_count"] == 3

    assert snapshot["edge_count"] == 2

    assert snapshot["chain_count"] == 1

    assert snapshot["alert_candidate_count"] == 1

    assert snapshot["evidence_provenance"] == {
        "E1": ["ALERT-1"],
        "E2": ["ALERT-2"]
    }


def test_automatic_quarantine_disabled(processor):

    snapshot = processor.process(
        empty_evidence(),
        "zeek-session",
        "suricata-session",
        NOW
    )

    assert not snapshot["automatic_quarantine"]
