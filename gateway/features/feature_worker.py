import fcntl
import logging
import signal
import time

from gateway.telemetry.storage import (
    TelemetryStore,
    DEFAULT_DATABASE
)

from gateway.features.window_engine import (
    WindowEngine,
    capture_session
)


LOGGER = logging.getLogger("features")


def main():

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [FEATURES] %(message)s"
    )

    lock_path = DEFAULT_DATABASE.with_name(
        "feature-worker.lock"
    )

    with lock_path.open("a") as lock:

        try:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            LOGGER.error("Feature worker already running")
            return 1

        store = TelemetryStore()

        running = True

        def stop(*_):

            nonlocal running
            running = False

        signal.signal(signal.SIGINT, stop)
        signal.signal(signal.SIGTERM, stop)

        try:

            engine = WindowEngine(store)

            last_window = None

            LOGGER.info(
                "Feature engine started: "
                "devices=%s window=%ss refresh=%ss",
                len(engine.device_ids),
                engine.window_seconds,
                engine.refresh_seconds
            )

            while running:

                session = capture_session("zeek")

                if session is None:

                    LOGGER.warning("Zeek unavailable")
                    time.sleep(5)
                    continue

                suricata_session = capture_session(
                    "suricata"
                )

                end = engine.aligned_window_end()

                key = (session, end)

                if key == last_window:

                    time.sleep(1)
                    continue

                vectors = engine.extract(
                    session=session,
                    suricata_session=suricata_session,
                    window_end=end
                )

                # Avoid publishing a window under a
                # capture session that changed mid-read.

                if capture_session("zeek") != session:

                    LOGGER.warning(
                        "Capture session changed; window discarded"
                    )

                    time.sleep(1)
                    continue

                count = engine.persist(vectors)

                last_window = key

                candidates = sum(
                    vector.quality_status == "candidate"
                    for vector in vectors
                )

                LOGGER.info(
                    "window=%s vectors=%s "
                    "candidate=%s total_device_bytes=%s",
                    end.isoformat(),
                    count,
                    candidates,
                    sum(
                        vector.total_bytes
                        for vector in vectors
                    )
                )

                time.sleep(1)

        finally:

            store.close()

    LOGGER.info("Feature engine stopped")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
