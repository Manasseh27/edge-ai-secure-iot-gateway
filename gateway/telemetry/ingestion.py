import argparse
import fcntl
import json
import logging
import os
import signal
import subprocess
import time

from collections import Counter
from pathlib import Path

from gateway.telemetry.normalizer import (
    TelemetryNormalizer
)

from gateway.telemetry.storage import (
    TelemetryStore,
    DEFAULT_DATABASE
)


ROOT = Path(__file__).resolve().parents[2]

SOURCES = [
    ("zeek", "conn", "logs/zeek/conn.log"),
    ("zeek", "iot_flow_stats",
     "logs/zeek/iot_flow_stats.log"),
    ("zeek", "http", "logs/zeek/http.log"),
    ("zeek", "dns", "logs/zeek/dns.log"),
    ("zeek", "ssl", "logs/zeek/ssl.log"),
    ("suricata", "eve", "logs/suricata/eve.json")
]

MAX_BATCH = 500
MAX_RECORD_BYTES = 1024 * 1024

LOGGER = logging.getLogger("telemetry")


def capture_session(sensor):

    result = subprocess.run(
        [
            "systemctl", "show",
            f"edge-gateway-{sensor}.service",
            "--property=InvocationID",
            "--value"
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10
    )

    session = result.stdout.strip()

    if not session or set(session) == {"0"}:
        return None

    return session


class IngestionEngine:

    def __init__(self, store, start_at_end=True):

        self.store = store
        self.normalizer = TelemetryNormalizer()
        self.start_at_end = start_at_end
        self.running = True
        self.counters = Counter()

    def stop(self, *_):
        self.running = False

    def process_source(
        self,
        sensor,
        stream,
        path,
        session_id
    ):

        path = Path(path)

        if not path.exists():
            return 0

        source_key = f"{sensor}:{stream}"

        processed = 0
        batch_counts = Counter()

        with path.open("rb") as source:

            info = os.fstat(source.fileno())

            checkpoint = self.store.checkpoint(
                source_key
            )

            same_file = (
                checkpoint is not None
                and checkpoint["file_device"] == info.st_dev
                and checkpoint["inode"] == info.st_ino
            )

            same_session = (
                checkpoint is not None
                and checkpoint["session_id"] == session_id
            )

            if checkpoint is None:

                offset = (
                    info.st_size
                    if self.start_at_end
                    else 0
                )

                LOGGER.info(
                    "New source %s at offset %s",
                    source_key,
                    offset
                )

            elif not same_session:

                offset = info.st_size

                LOGGER.warning(
                    "New capture session for %s; "
                    "starting at current end of file",
                    source_key
                )

            elif not same_file:

                offset = 0

                LOGGER.warning(
                    "File replacement detected: %s",
                    source_key
                )

            elif checkpoint["offset"] > info.st_size:

                offset = 0

                LOGGER.warning(
                    "File truncation detected: %s",
                    source_key
                )

            else:
                offset = checkpoint["offset"]

            # Avoid beginning inside a partially written
            # record when initializing at the end of a file.
            if offset == info.st_size and offset > 0:

                source.seek(offset - 1)

                if source.read(1) != b"\n":

                    cursor = offset

                    while cursor > 0:

                        length = min(cursor, 4096)

                        cursor -= length
                        source.seek(cursor)

                        chunk = source.read(length)
                        position = chunk.rfind(b"\n")

                        if position >= 0:
                            offset = cursor + position + 1
                            break

                    else:
                        offset = 0

            source.seek(offset)

            with self.store.connection:

                for _ in range(MAX_BATCH):

                    position = source.tell()

                    line = source.readline(
                        MAX_RECORD_BYTES + 1
                    )

                    if not line:
                        break

                    if len(line) > MAX_RECORD_BYTES:

                        raise RuntimeError(
                            f"Oversized record in "
                            f"{source_key} at {position}"
                        )

                    if not line.endswith(b"\n"):
                        source.seek(position)
                        break

                    try:

                        record = json.loads(line)

                        event = self.normalizer.normalize(
                            sensor,
                            stream,
                            session_id,
                            record
                        )

                        # Validate serialization before
                        # attempting database insertion.
                        event.to_json()

                    except (
                        ValueError,
                        TypeError,
                        KeyError,
                        OverflowError,
                        AttributeError,
                        OSError
                    ) as error:

                        self.store.record_error(
                            source_key,
                            position,
                            error
                        )

                        batch_counts["errors"] += 1

                    else:

                        inserted = self.store.insert_event(
                            event
                        )

                        if inserted:
                            batch_counts["inserted"] += 1
                        else:
                            batch_counts["duplicates"] += 1

                    processed += 1

                self.store.update_checkpoint(
                    source_key,
                    session_id,
                    info.st_dev,
                    info.st_ino,
                    source.tell()
                )

            self.counters.update(batch_counts)
            self.counters["processed"] += processed

        return processed

    def run(self, poll_interval=1.0):

        LOGGER.info("Telemetry ingestion started")

        last_report = time.monotonic()

        while self.running:

            sessions = {
                sensor: capture_session(sensor)
                for sensor in ("zeek", "suricata")
            }

            processed = 0

            for sensor, stream, relative_path in SOURCES:

                session_id = sessions[sensor]

                if session_id is None:
                    continue

                processed += self.process_source(
                    sensor,
                    stream,
                    ROOT / relative_path,
                    session_id
                )

            if time.monotonic() - last_report >= 10:

                LOGGER.info(
                    "processed=%s inserted=%s "
                    "duplicates=%s errors=%s stored=%s",
                    self.counters["processed"],
                    self.counters["inserted"],
                    self.counters["duplicates"],
                    self.counters["errors"],
                    self.store.count_events()
                )

                last_report = time.monotonic()

            if processed == 0:
                time.sleep(poll_interval)

        LOGGER.info("Telemetry ingestion stopped")


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_DATABASE
    )

    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Read existing files from their beginning "
             "when no checkpoint exists"
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [INGESTION] %(message)s"
    )

    args.database.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    lock_path = args.database.with_suffix(".lock")

    with lock_path.open("a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            LOGGER.error(
                "Another ingestion process is active"
            )

            return 1

        store = TelemetryStore(args.database)

        engine = IngestionEngine(
            store,
            start_at_end=not args.from_start
        )

        signal.signal(signal.SIGINT, engine.stop)
        signal.signal(signal.SIGTERM, engine.stop)

        try:
            engine.run()
        finally:
            store.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
