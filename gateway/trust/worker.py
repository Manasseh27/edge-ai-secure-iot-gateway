import fcntl
import logging
import math
import os
import signal
import sqlite3
import stat
import threading
import time

from contextlib import contextmanager
from pathlib import Path

from gateway.identity.registry import DEFAULT_IDENTITY_DATABASE
from gateway.trust.cli import evaluate_live, load_configuration


LOGGER = logging.getLogger("gateway.trust.worker")

RECOVERABLE_ERRORS = (
    OSError,
    sqlite3.Error,
    RuntimeError,
    ValueError,
    TypeError,
    KeyError
)


@contextmanager
def worker_lock(path):

    path = Path(path)

    parent = path.parent.stat()

    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.geteuid()
        or stat.S_IMODE(parent.st_mode) & 0o077
    ):
        raise RuntimeError(
            "Insecure trust worker runtime directory"
        )

    descriptor = os.open(
        path,
        os.O_CREAT
        | os.O_RDWR
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
        0o600
    )

    try:

        information = os.fstat(descriptor)

        if (
            not stat.S_ISREG(information.st_mode)
            or information.st_uid != os.geteuid()
            or information.st_nlink != 1
            or stat.S_IMODE(information.st_mode) & 0o077
        ):
            raise RuntimeError(
                "Insecure trust worker lock"
            )

        try:

            fcntl.flock(
                descriptor,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError as error:

            raise RuntimeError(
                "Trust worker already running"
            ) from error

        yield

    finally:

        os.close(descriptor)


def validate_worker_policy(
    interval_seconds,
    maximum_failures
):

    if (
        type(interval_seconds) not in (int, float)
        or not math.isfinite(interval_seconds)
        or not 1 <= interval_seconds <= 30
    ):
        raise ValueError(
            "Invalid trust assessment interval"
        )

    if (
        type(maximum_failures) is not int
        or not 1 <= maximum_failures <= 10
    ):
        raise ValueError(
            "Invalid maximum failure count"
        )


def qualify_report(report):

    if not isinstance(report, dict):
        raise ValueError(
            "Invalid trust assessment report"
        )

    if (
        report.get("network_authorization_granted") is not False
        or report.get("automatic_quarantine") is not False
    ):
        raise RuntimeError(
            "Unexpected enforcement state"
        )

    assessments = report["assessments"]

    if (
        not isinstance(assessments, list)
        or not assessments
        or len(assessments) != report["devices_assessed"]
    ):
        raise ValueError(
            "Incomplete trust assessment cycle"
        )

    device_ids = set()

    for assessment in assessments:

        device_id = assessment["device_id"]

        if device_id in device_ids:

            raise ValueError(
                "Duplicate device assessment"
            )

        device_ids.add(device_id)

        if assessment["decision"] not in (
            "eligible",
            "restricted",
            "denied"
        ):
            raise ValueError(
                "Invalid device trust decision"
            )

        if assessment["assessment_status"] not in (
            "assessed",
            "unavailable"
        ):
            raise ValueError(
                "Invalid device assessment status"
            )

        if (
            assessment["network_authorization_granted"] is not False
            or assessment["automatic_quarantine"] is not False
        ):
            raise RuntimeError(
                "Unexpected device enforcement state"
            )

    available = all(
        assessment["assessment_status"] == "assessed"
        for assessment in assessments
    )

    return (
        "available"
        if available and not report["source_errors"]
        else "degraded"
    )


def run_worker(
    stop_event,
    interval_seconds,
    maximum_failures,
    evaluator=None,
    clock=None
):

    validate_worker_policy(
        interval_seconds,
        maximum_failures
    )

    evaluator = evaluator or evaluate_live
    clock = clock or time.monotonic

    consecutive_failures = 0

    LOGGER.info(
        "Trust worker started interval_seconds=%s "
        "maximum_failures=%s enforcement=advisory",
        interval_seconds,
        maximum_failures
    )

    while not stop_event.is_set():

        started = clock()

        try:

            report = evaluator()

            status = qualify_report(report)

            consecutive_failures = 0

            distribution = report["decision_distribution"]

            LOGGER.info(
                "trust_cycle status=%s devices=%s "
                "eligible=%s restricted=%s denied=%s "
                "inserted=%s transitions=%s "
                "source_errors=%s duration_ms=%.2f",

                status,
                report["devices_assessed"],
                distribution.get("eligible", 0),
                distribution.get("restricted", 0),
                distribution.get("denied", 0),
                report["assessments_inserted"],
                report["transitions_created"],
                len(report["source_errors"]),
                (clock() - started) * 1000
            )

        except RECOVERABLE_ERRORS:

            consecutive_failures += 1

            LOGGER.exception(
                "Trust assessment cycle failed "
                "consecutive_failures=%s",
                consecutive_failures
            )

            if consecutive_failures >= maximum_failures:

                LOGGER.error(
                    "Maximum operational failures reached"
                )

                return 1

        elapsed = clock() - started

        delay = max(
            1.0,
            interval_seconds - elapsed
        )

        if stop_event.wait(delay):

            break

    LOGGER.info(
        "Trust worker stopped gracefully"
    )

    return 0


def main():

    logging.basicConfig(
        level=logging.INFO,

        format=(
            "%(asctime)s "
            "%(levelname)s "
            "%(name)s "
            "%(message)s"
        )
    )

    if os.geteuid() == 0:

        LOGGER.error(
            "Trust worker must run as the identity owner"
        )

        return 1

    stop_event = threading.Event()

    def shutdown_handler(signum, frame):

        stop_event.set()

    signal.signal(
        signal.SIGTERM,
        shutdown_handler
    )

    signal.signal(
        signal.SIGINT,
        shutdown_handler
    )

    try:

        configuration = load_configuration(
            "trust.yaml",
            "trust"
        )["worker"]

        lock_path = (
            Path(DEFAULT_IDENTITY_DATABASE).parent
            / "trust-worker.lock"
        )

        with worker_lock(lock_path):

            return run_worker(
                stop_event=stop_event,

                interval_seconds=configuration[
                    "interval_seconds"
                ],

                maximum_failures=configuration[
                    "maximum_consecutive_failures"
                ]
            )

    except RECOVERABLE_ERRORS:

        LOGGER.exception(
            "Trust worker initialization failed"
        )

        return 1


if __name__ == "__main__":

    raise SystemExit(main())
