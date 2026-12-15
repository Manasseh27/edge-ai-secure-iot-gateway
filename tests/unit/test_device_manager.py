import sys
import unittest

from pathlib import Path
from unittest.mock import patch, call

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "scripts"))

import device_manager as manager


class TestDeviceManager(unittest.TestCase):

    @patch.object(manager, "stop_device")
    @patch.object(manager, "start_device")
    @patch.object(manager, "collector_health")
    @patch.object(manager, "preflight")
    def test_partial_startup_rollback(
        self,
        preflight,
        collector_health,
        start_device,
        stop_device
    ):
        collector_health.return_value = (True, True)

        start_device.side_effect = [
            True,
            True,
            RuntimeError("Simulated HVAC startup failure")
        ]

        with self.assertRaisesRegex(
            RuntimeError,
            "Simulated HVAC startup failure"
        ):
            manager.start_all()

        self.assertEqual(
            start_device.call_args_list,
            [
                call("server"),
                call("camera"),
                call("hvac")
            ]
        )

        self.assertEqual(
            stop_device.call_args_list,
            [
                call("camera"),
                call("server")
            ]
        )

    @patch.object(manager, "stop_device")
    @patch.object(manager, "start_device")
    @patch.object(manager, "collector_health")
    @patch.object(manager, "preflight")
    def test_rollback_preserves_existing_devices(
        self,
        preflight,
        collector_health,
        start_device,
        stop_device
    ):
        collector_health.return_value = (True, True)

        start_device.side_effect = [
            False,
            True,
            RuntimeError("Simulated startup failure")
        ]

        with self.assertRaises(RuntimeError):
            manager.start_all()

        stop_device.assert_called_once_with("camera")

    @patch.object(manager, "stop_device")
    @patch.object(manager, "start_device")
    @patch.object(manager, "preflight")
    def test_preflight_failure_prevents_startup(
        self,
        preflight,
        start_device,
        stop_device
    ):
        preflight.side_effect = RuntimeError(
            "Unmanaged process detected"
        )

        with self.assertRaises(RuntimeError):
            manager.start_all()

        start_device.assert_not_called()
        stop_device.assert_not_called()

    @patch.object(manager, "stop_device")
    def test_shutdown_order(self, stop_device):
        manager.stop_all()

        self.assertEqual(
            stop_device.call_args_list,
            [
                call("camera"),
                call("hvac"),
                call("lock"),
                call("printer"),
                call("server")
            ]
        )

    @patch.object(manager, "running_pid")
    def test_duplicate_startup_prevention(
        self,
        running_pid
    ):
        running_pid.return_value = 12345

        result = manager.start_device("camera")

        self.assertFalse(result)

    @patch.object(manager, "stop_device")
    def test_shutdown_continues_after_failure(
        self,
        stop_device
    ):
        stop_device.side_effect = [
            RuntimeError("Simulated camera shutdown failure"),
            None,
            None,
            None,
            None
        ]

        with self.assertRaisesRegex(
            RuntimeError,
            "Simulated camera shutdown failure"
        ):
            manager.stop_all()

        self.assertEqual(stop_device.call_count, 5)


if __name__ == "__main__":
    unittest.main()
