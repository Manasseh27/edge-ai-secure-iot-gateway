import fcntl
import json
import signal
import time

from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from gateway.telemetry.storage import (
    TelemetryStore,
    DEFAULT_DATABASE
)

from gateway.features.schema import (
    FEATURE_SCHEMA_VERSION
)

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.inference.model_loader import (
    ModelRegistry
)

from intelligence.inference.engine import (
    LiveInferenceEngine
)

from intelligence.inference.storage import (
    InferenceStorage
)


ROOT = Path(__file__).resolve().parents[2]

running = True


def stop_worker(signum, frame):

    global running

    running = False


def main():

    configuration = yaml.safe_load(
        (ROOT / "config/intelligence.yaml").read_text()
    )["intelligence"]

    version = configuration["model_version"]

    interval = configuration["inference"]["interval_seconds"]

    if interval <= 0:
        raise ValueError("Invalid inference interval")

    lock_path = DEFAULT_DATABASE.with_name(
        "inference-worker.lock"
    )

    signal.signal(signal.SIGTERM, stop_worker)

    signal.signal(signal.SIGINT, stop_worker)

    with lock_path.open("a") as lock:

        try:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            raise SystemExit(
                "Inference worker already running"
            )

        registry = ModelRegistry(
            version=version
        ).load()

        engine = LiveInferenceEngine(registry)

        store = TelemetryStore()

        storage = InferenceStorage(
            store.connection
        )

        print("[READY] Live AI inference engine operational")

        try:

            while running:

                cycle_started = time.monotonic()

                session = capture_session("zeek")

                if session:

                    now = datetime.now(timezone.utc)

                    cutoff = utc_string(
                        now - timedelta(seconds=30)
                    )

                    rows = store.connection.execute("""
                        SELECT
                            f.device_id,
                            f.window_end,
                            f.capture_session,
                            f.payload

                        FROM feature_vectors AS f

                        JOIN capture_quality AS q

                          ON q.sensor = 'zeek'

                         AND q.session_id = f.capture_session

                         AND q.status = 'validated'

                        WHERE f.capture_session = ?

                          AND f.schema_version = ?

                          AND f.window_end >= ?

                        ORDER BY f.window_end, f.device_id

                    """, (
                        session,
                        FEATURE_SCHEMA_VERSION,
                        cutoff
                    )).fetchall()

                    results = []

                    for row in rows:

                        if not running:
                            break

                        if storage.exists(
                            row["device_id"],
                            row["window_end"],
                            row["capture_session"],
                            version,
                            registry.manifest_hash
                        ):

                            continue

                        vector = json.loads(row["payload"])

                        if (
                            vector.get("device_id") != row["device_id"]
                            or vector.get("window_end") != row["window_end"]
                            or vector.get("capture_session") != session
                        ):

                            raise ValueError(
                                "Feature record identity mismatch"
                            )

                        result = engine.evaluate(vector)

                        results.append(result)

                    if results and capture_session("zeek") == session:

                        with store.connection:

                            quality = store.connection.execute("""
                                SELECT status
                                FROM capture_quality
                                WHERE sensor = 'zeek'
                                  AND session_id = ?
                            """, (session,)).fetchone()

                            if quality and quality[0] == "validated":

                                for result in results:

                                    if not storage.insert(result):
                                        continue

                                    intelligence = result["intelligence"]

                                    if intelligence is None:

                                        print(
                                            f"[SKIPPED] "
                                            f"{result['device_id']} "
                                            f"{result['rejection_reasons']}"
                                        )

                                    else:

                                        print(
                                            f"[AI] {result['device_id']} "
                                            f"percentile="
                                            f"{intelligence['ensemble_percentile']:.2f} "
                                            f"anomaly="
                                            f"{intelligence['anomaly_detected']} "
                                            f"latency="
                                            f"{result['inference_latency_ms']:.2f}ms"
                                        )

                elapsed = time.monotonic() - cycle_started

                time.sleep(
                    max(0.1, interval - elapsed)
                )

        finally:

            store.close()

            print("[STOPPED] Live inference worker")


if __name__ == "__main__":

    main()
