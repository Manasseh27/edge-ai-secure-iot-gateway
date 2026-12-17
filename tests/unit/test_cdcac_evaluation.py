from pathlib import Path

import pytest
import yaml

from intelligence.cdcac.engine import CDCACEngine

from simulation.scenarios.cdcac_evaluation import (
    build_scenarios,
    evaluate,
    summarize
)


ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def engine():

    configuration = yaml.safe_load(
        (ROOT / "config/cdcac.yaml").read_text()
    )["cdcac"]

    return CDCACEngine(configuration)


@pytest.mark.parametrize(
    "scenario",
    build_scenarios(),
    ids=lambda item: item["name"]
)
def test_controlled_scenario(engine, scenario):

    results = evaluate(
        engine,
        [scenario]
    )

    assert results[0]["passed"]


def test_evaluation_summary(engine):

    results = evaluate(
        engine,
        build_scenarios()
    )

    summary = summarize(results)

    assert summary["total_scenarios"] == 12

    assert summary["true_positive"] == 3

    assert summary["true_negative"] == 9

    assert summary["false_positive"] == 0

    assert summary["false_negative"] == 0


def test_evaluation_is_deterministic(engine):

    first = evaluate(
        engine,
        build_scenarios()
    )

    second = evaluate(
        engine,
        build_scenarios()
    )

    for row in first + second:

        row.pop("execution_ms")

    assert first == second


def test_distinct_device_depth(engine):

    results = evaluate(
        engine,
        build_scenarios()
    )

    for result in results:

        chain = result["strongest_chain"]

        if chain is None:
            continue

        assert chain["depth"] == len(
            set(chain["device_ids"])
        )


def test_propagation_score_bounded(engine):

    results = evaluate(
        engine,
        build_scenarios()
    )

    for result in results:

        chain = result["strongest_chain"]

        if chain is None:
            continue

        assert 0 <= chain["propagation_score"] <= 100
