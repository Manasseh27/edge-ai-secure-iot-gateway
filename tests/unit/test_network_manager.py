import sys

from pathlib import Path
from unittest.mock import patch

import pytest


ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "scripts"))

import network_manager as manager


@pytest.mark.parametrize(
    "bridge,namespaces,interfaces,mirror,expected",
    [
        (True, True, True, True, "READY"),
        (True, False, False, True, "STALE"),
        (False, False, False, False, "ABSENT"),
        (True, True, False, True, "PARTIAL"),
        (False, True, True, False, "PARTIAL"),
    ]
)
def test_network_state(
    bridge,
    namespaces,
    interfaces,
    mirror,
    expected
):
    def interface_exists(name):
        if name == manager.MIRROR:
            return mirror

        if name == manager.BRIDGE:
            return bridge

        return interfaces

    with patch.object(
        manager,
        "bridge_exists",
        return_value=bridge
    ), patch.object(
        manager,
        "existing_namespaces",
        return_value=(
            manager.NAMESPACES if namespaces else set()
        )
    ), patch.object(
        manager,
        "interface_exists",
        side_effect=interface_exists
    ), patch.object(
        manager,
        "bridge_ports",
        return_value=manager.EXPECTED_PORTS
    ):
        assert manager.inspect_network() == expected


def test_unexpected_ports_rejected():
    with patch.object(
        manager,
        "bridge_exists",
        return_value=True
    ), patch.object(
        manager,
        "bridge_ports",
        return_value=manager.EXPECTED_PORTS | {"eth1"}
    ):
        with pytest.raises(
            RuntimeError,
            match="Unexpected ports"
        ):
            manager.assert_project_bridge()


def test_partial_state_refuses_recovery():
    with patch.object(
        manager,
        "assert_project_bridge"
    ), patch.object(
        manager,
        "inspect_network",
        return_value="PARTIAL"
    ), patch.object(
        manager,
        "execute"
    ) as execute:
        with pytest.raises(RuntimeError):
            manager.start_network()

        execute.assert_not_called()


def test_active_processes_prevent_teardown():
    namespace = next(iter(manager.NAMESPACES))

    with patch.object(
        manager,
        "assert_project_bridge"
    ), patch.object(
        manager,
        "existing_namespaces",
        return_value={namespace}
    ), patch.object(
        manager,
        "namespace_pids",
        return_value=["12345"]
    ), patch.object(
        manager,
        "run_script"
    ) as run_script:
        with pytest.raises(
            RuntimeError,
            match="active processes"
        ):
            manager.stop_network()

        run_script.assert_not_called()
