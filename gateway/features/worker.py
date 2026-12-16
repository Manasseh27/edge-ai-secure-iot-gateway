import logging
import signal
import time
import fcntl

from gateway.telemetry.storage import (
    TelemetryStore,
    DEFAULT_DATABASE
)

from gateway.features.persistent_accounting import (
    PersistentAccounting
)


LOGGER = logging.getLogger("accounting")


def main():

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [ACCOUNTING] %(message)s"
    )

    lock_path = DEFAULT_DATABASE.with_name(
        "accounting.lock"
    )

    with lock_path.open("a") as lock:

        try:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            LOGGER.error(
                "Accounting worker already running"
            )

            return 1

        store = TelemetryStore()

        running = True

        def stop(*_):

            nonlocal running

            running = False

        signal.signal(signal.SIGINT, stop)
        signal.signal(signal.SIGTERM, stop)

        processed = 0
        generated = 0

        try:

            engine = PersistentAccounting(store)

            LOGGER.info(
                "Persistent accounting worker started"
            )

            last_report = time.monotonic()

            while running:

                count, inserted = engine.process_batch()

                processed += count
                generated += inserted

                if time.monotonic() - last_report >= 10:

                    LOGGER.info(
                        "events_processed=%s "
                        "traffic_deltas=%s",
                        processed,
                        generated
                    )

                    last_report = time.monotonic()

                if count == 0:

                    time.sleep(1)

        finally:

            store.close()

        LOGGER.info("Accounting worker stopped")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
