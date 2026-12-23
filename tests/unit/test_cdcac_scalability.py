import pytest

from simulation.scenarios.cdcac_scalability import (
    build_workload,
    execute_case
)


def test_sparse_workload():

    observations, communications = build_workload(
        "sparse", 20
    )

    assert len(observations) == 20
    assert len(communications) == 16

    assert len({
        item.device_id
        for item in observations
    }) == 20


def test_dense_workload():

    observations, communications = build_workload(
        "dense", 10
    )

    assert len(observations) == 10
    assert len(communications) == 40

    assert len({
        item.device_id
        for item in observations
    }) == 5


def test_workload_determinism():

    assert (
        build_workload("dense", 10)
        == build_workload("dense", 10)
    )


def test_sparse_correlation_execution():

    result = execute_case("sparse", 5, 2)

    assert result["status"] == "completed"
    assert result["graph_nodes"] == 5
    assert result["graph_edges"] == 4
    assert result["alert_candidates"] > 0
    assert len(result["wall_samples_ms"]) == 2
    assert result["peak_process_memory_mib"] > 0


def test_dense_correlation_execution():

    result = execute_case("dense", 10, 1)

    assert result["graph_nodes"] == 10
    assert result["graph_edges"] > 10
    assert result["correlation_chains"] > 0


@pytest.mark.parametrize(
    "workload,size",
    [
        ("unknown", 5),
        ("sparse", 0),
        ("dense", 7),
        ("dense", 1000)
    ]
)
def test_invalid_workload_rejected(workload, size):

    with pytest.raises(ValueError):

        build_workload(workload, size)
