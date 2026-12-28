from unittest.mock import Mock

import pytest

from gateway.trust.worker import (
    qualify_report,
    run_worker,
    validate_worker_policy,
    worker_lock
)


def report(
    decision="eligible",
    status="assessed",
    source_errors=None
):

    return {
        "devices_assessed": 1,
        "assessments_inserted": 1,
        "transitions_created": 1,

        "decision_distribution": {
            decision: 1
        },

        "source_errors": source_errors or [],

        "network_authorization_granted": False,

        "automatic_quarantine": False,

        "assessments": [
            {
                "device_id": "IOT-001",
                "decision": decision,
                "assessment_status": status,
                "network_authorization_granted": False,
                "automatic_quarantine": False
            }
        ]
    }


def stop_controller(wait_results):

    controller = Mock()

    controller.is_set.return_value = False

    controller.wait.side_effect = wait_results

    return controller


def test_available_assessment():

    assert qualify_report(report()) == "available"


def test_valid_denied_assessment():

    assert qualify_report(
        report(decision="denied")
    ) == "available"


def test_unavailable_assessment():

    assert qualify_report(
        report(
            decision="denied",
            status="unavailable"
        )
    ) == "degraded"


def test_source_failure_status():

    assert qualify_report(
        report(
            decision="denied",
            status="unavailable",
            source_errors=[
                "SECURITY_EVIDENCE_UNAVAILABLE"
            ]
        )
    ) == "degraded"


def test_empty_report_rejected():

    data = report()
    data["assessments"] = []

    with pytest.raises(ValueError):

        qualify_report(data)


def test_duplicate_device_rejected():

    data = report()

    data["assessments"].append(
        dict(data["assessments"][0])
    )

    data["devices_assessed"] = 2

    with pytest.raises(ValueError):

        qualify_report(data)


@pytest.mark.parametrize(
    "field",
    [
        "network_authorization_granted",
        "automatic_quarantine"
    ]
)
def test_unexpected_enforcement_rejected(field):

    data = report()

    data[field] = True

    with pytest.raises(RuntimeError):

        qualify_report(data)


def test_device_level_enforcement_rejected():

    data = report()

    data["assessments"][0][
        "automatic_quarantine"
    ] = True

    with pytest.raises(RuntimeError):

        qualify_report(data)


def test_continuous_assessment_cycles():

    evaluator = Mock(
        return_value=report()
    )

    controller = stop_controller([
        False, False, True
    ])

    result = run_worker(
        controller,
        interval_seconds=10,
        maximum_failures=3,
        evaluator=evaluator,
        clock=lambda: 100
    )

    assert result == 0
    assert evaluator.call_count == 3


def test_degraded_assessment_not_worker_failure():

    evaluator = Mock(
        return_value=report(
            decision="denied",
            status="unavailable"
        )
    )

    controller = stop_controller([
        False, False, True
    ])

    result = run_worker(
        controller,
        interval_seconds=10,
        maximum_failures=2,
        evaluator=evaluator
    )

    assert result == 0
    assert evaluator.call_count == 3


def test_transient_failure_recovery():

    evaluator = Mock(
        side_effect=[
            OSError("Temporary failure"),
            report()
        ]
    )

    controller = stop_controller([
        False, True
    ])

    result = run_worker(
        controller,
        interval_seconds=10,
        maximum_failures=3,
        evaluator=evaluator
    )

    assert result == 0
    assert evaluator.call_count == 2


def test_consecutive_failure_limit():

    evaluator = Mock(
        side_effect=OSError(
            "Persistent database failure"
        )
    )

    controller = stop_controller([
        False, False
    ])

    result = run_worker(
        controller,
        interval_seconds=10,
        maximum_failures=3,
        evaluator=evaluator
    )

    assert result == 1
    assert evaluator.call_count == 3


def test_success_resets_failure_counter():

    evaluator = Mock(
        side_effect=[
            OSError("First failure"),
            report(),
            OSError("Second failure"),
            report()
        ]
    )

    controller = stop_controller([
        False, False, False, True
    ])

    result = run_worker(
        controller,
        interval_seconds=10,
        maximum_failures=2,
        evaluator=evaluator
    )

    assert result == 0
    assert evaluator.call_count == 4


def test_stop_before_first_cycle():

    controller = Mock()
    controller.is_set.return_value = True

    evaluator = Mock()

    result = run_worker(
        controller,
        interval_seconds=10,
        maximum_failures=3,
        evaluator=evaluator
    )

    assert result == 0

    evaluator.assert_not_called()


@pytest.mark.parametrize(
    "interval",
    [
        0,
        -1,
        31,
        True,
        "10",
        float("nan"),
        float("inf")
    ]
)
def test_invalid_assessment_interval(interval):

    with pytest.raises(ValueError):

        validate_worker_policy(interval, 3)


@pytest.mark.parametrize(
    "maximum",
    [0, -1, 11, True, "3"]
)
def test_invalid_failure_threshold(maximum):

    with pytest.raises(ValueError):

        validate_worker_policy(10, maximum)


def test_worker_single_instance_lock(tmp_path):

    tmp_path.chmod(0o700)

    path = tmp_path / "trust-worker.lock"

    with worker_lock(path):

        with pytest.raises(
            RuntimeError,
            match="already running"
        ):

            with worker_lock(path):

                pass


def test_worker_lock_released(tmp_path):

    tmp_path.chmod(0o700)

    path = tmp_path / "trust-worker.lock"

    with worker_lock(path):

        pass

    with worker_lock(path):

        pass


def test_insecure_lock_permissions(tmp_path):

    tmp_path.chmod(0o700)

    path = tmp_path / "trust-worker.lock"

    path.touch()
    path.chmod(0o644)

    with pytest.raises(RuntimeError):

        with worker_lock(path):

            pass


def test_insecure_runtime_directory(tmp_path):

    tmp_path.chmod(0o755)

    path = tmp_path / "trust-worker.lock"

    with pytest.raises(RuntimeError):

        with worker_lock(path):

            pass
