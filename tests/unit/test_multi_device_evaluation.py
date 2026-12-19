from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from intelligence.cdcac.engine import CDCACEngine
from intelligence.cdcac.schema import CommunicationEvidence

from simulation.scenarios.multi_device_evaluation import (
    replay_controls
)


@pytest.fixture
def engine():

    root = Path(__file__).resolve().parents[2]

    config = yaml.safe_load(
        (root / "config/cdcac.yaml").read_text()
    )["cdcac"]

    return CDCACEngine(config)


@pytest.fixture
def evidence():

    return (
        CommunicationEvidence(
            evidence_id="EVID-001",
            source_device="IOT-001",
            destination_device="IOT-005",
            timestamp="2026-12-19T07:00:05Z",
            protocol="tcp",
            capture_session="session-1",
            protocol_evidence=True
        ),
        CommunicationEvidence(
            evidence_id="EVID-002",
            source_device="IOT-003",
            destination_device="IOT-001",
            timestamp="2026-12-19T07:00:25Z",
            protocol="tcp",
            capture_session="session-1",
            protocol_evidence=True
        )
    )


def test_three_device_replay(engine, evidence):

    result = replay_controls(engine, *evidence)

    assert result["passed"]

    assert result["positive"]["alert_candidates"] >= 1


def test_missing_link_rejected(engine, evidence):

    result = replay_controls(engine, *evidence)

    assert not result["missing_link_control"]["chains"]


def test_replay_provenance(engine, evidence):

    result = replay_controls(engine, *evidence)

    assert result["risk_observations_simulated"] is True

    assert result["evaluation_type"] == (
        "captured_evidence_with_simulated_risk"
    )


def test_cross_session_rejected(engine, evidence):

    first, second = evidence

    with pytest.raises(ValueError):

        replay_controls(
            engine,
            first,
            replace(second, capture_session="session-2")
        )


def test_invalid_time_order_rejected(engine, evidence):

    first, second = evidence

    with pytest.raises(ValueError):

        replay_controls(
            engine,
            first,
            replace(second, timestamp=first.timestamp)
        )


def test_unrelated_evidence_rejected(engine, evidence):

    first, second = evidence

    with pytest.raises(ValueError):

        replay_controls(
            engine,
            first,
            replace(second, destination_device="IOT-004")
        )


def test_unqualified_protocol_evidence(engine, evidence):

    first, second = evidence

    result = replay_controls(
        engine,
        first,
        replace(second, protocol_evidence=False)
    )

    assert not result["passed"]
