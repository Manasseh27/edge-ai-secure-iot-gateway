from datetime import datetime, timedelta, timezone
from pathlib import Path

import networkx as nx
import pytest
import yaml

from intelligence.cdcac.schema import (
    RiskObservation,
    CommunicationEvidence
)

from intelligence.cdcac.engine import CDCACEngine


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 16, 8, 0,
    tzinfo=timezone.utc
)


def timestamp(seconds):

    return (
        NOW + timedelta(seconds=seconds)
    ).isoformat()


@pytest.fixture
def engine():

    configuration = yaml.safe_load(
        (ROOT / "config/cdcac.yaml").read_text()
    )["cdcac"]

    return CDCACEngine(configuration)


def observation(
    device,
    seconds,
    risk=75,
    session="test-session"
):

    return RiskObservation(
        observation_id=f"{device}-{seconds}",
        device_id=device,
        timestamp=timestamp(seconds),
        risk_score=risk,
        capture_session=session
    )


def communication(
    source,
    destination,
    seconds,
    qualified=True,
    session="test-session"
):

    return CommunicationEvidence(
        evidence_id=f"{source}-{destination}-{seconds}",
        source_device=source,
        destination_device=destination,
        timestamp=timestamp(seconds),
        protocol="tcp",
        capture_session=session,
        protocol_evidence=qualified
    )


def scenario():

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 20),
        observation("IOT-003", 40),
        observation("IOT-004", 71)
    ]

    communications = [
        communication("IOT-002", "IOT-001", 10),
        communication("IOT-003", "IOT-002", 30),
        communication("IOT-004", "IOT-003", 55)
    ]

    return observations, communications


def test_empty_graph(engine):

    result = engine.correlate([], [])

    assert result["node_count"] == 0

    assert result["chains"] == []


def test_normal_device_excluded(engine):

    result = engine.correlate(
        [observation("IOT-001", 0, risk=20)],
        []
    )

    assert result["node_count"] == 0


def test_risk_boundary_excluded(engine):

    result = engine.correlate(
        [observation("IOT-001", 0, risk=50)],
        []
    )

    assert result["node_count"] == 0


def test_graph_construction(engine):

    observations, communications = scenario()

    result = engine.correlate(
        observations,
        communications
    )

    assert result["node_count"] == 4

    assert result["edge_count"] == 3


def test_graph_is_acyclic(engine):

    observations, communications = scenario()

    graph = engine.build_graph(
        observations,
        communications
    )

    assert nx.is_directed_acyclic_graph(graph)


def test_four_device_chain(engine):

    observations, communications = scenario()

    result = engine.correlate(
        observations,
        communications
    )

    chain = result["chains"][0]

    assert chain.depth == 4

    assert chain.device_ids == (
        "IOT-001",
        "IOT-002",
        "IOT-003",
        "IOT-004"
    )


def test_propagation_formula(engine):

    result = engine.scorer.calculate(4, 71)

    assert result["score"] == pytest.approx(
        80 + 500 / 71,
        abs=0.0001
    )


def test_propagation_bounded(engine):

    result = engine.scorer.calculate(5, 1)

    assert result["score"] == 100

    assert result["raw_score"] > 100


def test_zero_spread_guard(engine):

    result = engine.scorer.calculate(3, 0)

    assert result["score"] == 100


def test_no_communication_no_edges(engine):

    observations, _ = scenario()

    result = engine.correlate(
        observations,
        []
    )

    assert result["edge_count"] == 0

    assert result["chains"] == []


def test_unqualified_protocol_rejected(engine):

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 20)
    ]

    communications = [
        communication(
            "IOT-002",
            "IOT-001",
            10,
            qualified=False
        )
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["edge_count"] == 0


def test_temporal_window_enforced(engine):

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 100)
    ]

    communications = [
        communication("IOT-002", "IOT-001", 50)
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["edge_count"] == 0


def test_session_isolation(engine):

    observations = [
        observation("IOT-001", 0),
        observation(
            "IOT-002",
            20,
            session="other-session"
        )
    ]

    communications = [
        communication("IOT-002", "IOT-001", 10)
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["edge_count"] == 0


def test_communication_direction(engine):

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 20)
    ]

    communications = [
        communication("IOT-001", "IOT-002", 10)
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["edge_count"] == 0


def test_communication_time_alignment(engine):

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 20)
    ]

    communications = [
        communication("IOT-002", "IOT-001", 25)
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["edge_count"] == 0


def test_two_devices_not_chain(engine):

    observations, communications = scenario()

    result = engine.correlate(
        observations[:2],
        communications[:1]
    )

    assert result["chains"] == []


def test_chain_evidence_preserved(engine):

    observations, communications = scenario()

    result = engine.correlate(
        observations,
        communications
    )

    assert len(
        result["chains"][0].evidence_ids
    ) == 3


def test_alert_candidate(engine):

    observations, communications = scenario()

    result = engine.correlate(
        observations,
        communications
    )

    assert result["alert_candidates"]

    assert result["alert_candidates"][0].depth == 4


def test_duplicate_device_not_counted(engine):

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 20),
        observation("IOT-001", 40)
    ]

    communications = [
        communication("IOT-002", "IOT-001", 10),
        communication("IOT-001", "IOT-002", 30)
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["chains"] == []


def test_duplicate_observation_rejected(engine):

    item = observation("IOT-001", 0)

    with pytest.raises(ValueError):

        engine.correlate(
            [item, item],
            []
        )


def test_simultaneous_observations_not_linked(engine):

    observations = [
        observation("IOT-001", 0),
        observation("IOT-002", 0)
    ]

    communications = [
        communication("IOT-002", "IOT-001", 0)
    ]

    result = engine.correlate(
        observations,
        communications
    )

    assert result["edge_count"] == 0


def test_invalid_risk_rejected():

    with pytest.raises(ValueError):

        observation(
            "IOT-001",
            0,
            risk=101
        )
