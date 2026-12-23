from copy import deepcopy

from simulation.scenarios.cdcac_benchmark import (
    load_configuration
)

from simulation.scenarios.cdcac_sensitivity import (
    generate_dataset,
    build_configurations,
    run_sensitivity
)


def test_dataset_reproducibility():

    assert (
        generate_dataset(73, 2)
        == generate_dataset(73, 2)
    )


def test_configuration_count():

    configuration = load_configuration()

    assert len(
        build_configurations(configuration)
    ) == 12


def test_production_configuration_unchanged():

    configuration = load_configuration()

    original = deepcopy(configuration)

    run_sensitivity(
        configuration,
        seed=73,
        trials=1
    )

    assert configuration == original


def test_one_parameter_changes_at_a_time():

    configuration = load_configuration()

    variants = build_configurations(configuration)

    for variant in variants[1:]:

        changes = []

        for section in ("correlation", "propagation"):

            for key, value in configuration[section].items():

                if (
                    variant["configuration"][section][key]
                    != value
                ):

                    changes.append(key)

        assert len(changes) == 1


def test_baseline_changes_are_zero():

    results = run_sensitivity(
        load_configuration(),
        seed=73,
        trials=1
    )

    baseline = results[0]

    assert all(
        change == 0
        for change in baseline[
            "relative_to_baseline"
        ].values()
    )


def test_all_variants_use_same_sample_count():

    results = run_sensitivity(
        load_configuration(),
        seed=73,
        trials=2
    )

    assert all(
        result["metrics"]["samples"] == 18
        for result in results
    )


def test_protocol_evidence_requirement_preserved():

    variants = build_configurations(
        load_configuration()
    )

    for variant in variants:

        correlation = variant["configuration"]["correlation"]

        assert correlation["require_protocol_evidence"]
        assert correlation["require_communication_evidence"]
