from unittest.mock import Mock

import pytest

from gateway.trust.evidence import EvidenceError

from gateway.trust.runtime import (
    RuntimeBindingReader,
    REQUIRED_COMPONENTS
)


@pytest.fixture
def services():

    return {
        component: f"{index:032x}"

        for index, component in enumerate(
            REQUIRED_COMPONENTS,
            start=1
        )
    }


def create_reader(
    services_reader,
    model_verifier=None
):

    return RuntimeBindingReader(
        model_version="1.0.0",
        risk_policy_version="1.0.0",
        algorithm_version="1.0.0",
        model_verifier=(
            model_verifier
            or Mock(return_value="a" * 64)
        ),
        services_reader=services_reader
    )


def test_qualified_runtime_binding(services):

    reader = create_reader(
        Mock(return_value=services)
    )

    binding = reader()

    assert binding.capture_session == services["zeek"]

    assert binding.suricata_session == services["suricata"]

    assert binding.model_manifest_sha256 == "a" * 64


def test_stable_runtime_binding(services):

    reader = create_reader(
        Mock(return_value=services)
    )

    assert reader() == reader()


def test_incomplete_service_inventory(services):

    services.pop("risk")

    reader = create_reader(
        Mock(return_value=services)
    )

    with pytest.raises(EvidenceError):

        reader()


def test_service_restart_during_verification(services):

    changed = dict(services)

    changed["zeek"] = "f" * 32

    reader = create_reader(
        Mock(
            side_effect=[
                services,
                changed
            ]
        )
    )

    with pytest.raises(
        EvidenceError,
        match="changed during"
    ):

        reader()


@pytest.mark.parametrize(
    "component",
    [
        "zeek",
        "suricata",
        "inference",
        "risk",
        "cdcac"
    ]
)
def test_runtime_generation_change(
    services,
    component
):

    changed = dict(services)

    changed[component] = "f" * 32

    reader = create_reader(
        Mock(
            side_effect=[
                services,
                services,
                changed,
                changed
            ]
        )
    )

    reader()

    with pytest.raises(
        EvidenceError,
        match="generation changed"
    ):

        reader()


def test_model_verification_failure(services):

    verifier = Mock(
        side_effect=ValueError(
            "Artifact integrity failure"
        )
    )

    reader = create_reader(
        Mock(return_value=services),
        verifier
    )

    with pytest.raises(ValueError):

        reader()


def test_invalid_manifest_digest(services):

    reader = create_reader(
        Mock(return_value=services),
        Mock(return_value="invalid")
    )

    with pytest.raises(ValueError):

        reader()
