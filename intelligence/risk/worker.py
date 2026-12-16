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

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.training.dataset_builder import (
    sha256_file
)

from intelligence.risk.processor import (
    RiskProcessor
)


ROOT = Path(__file__).resolve().parents[2]

running = True


def stop_worker(signum, frame):

    global running

    running = False


def main():

    configuration = yaml.safe_load(
        (ROOT / "config/risk.yaml").read_text()
    )["risk"]

    intelligence_config = yaml.safe_load(
        (ROOT / "config/intelligence.yaml").read_text()
    )["intelligence"]

    version = intelligence_config["model_version"]

    manifest_path = (
        ROOT
        / intelligence_config["storage"]["directory"]
        / f"ensemble-v{version}"
        / "manifest.json"
    )

    manifest_hash = sha256_file(manifest_path)

    interval = configuration[
        "processing"
    ]["interval_seconds"]

    maximum_age = configuration[
        "processing"
    ]["maximum_observation_age_seconds"]

    if interval <= 0 or maximum_age <= 0:

        raise ValueError(
            "Invalid risk processing configuration"
        )

    lock_path = DEFAULT_DATABASE.with_name(
        "risk-worker.lock"
    )

    signal.signal(signal.SIGINT, stop_worker)

    signal.signal(signal.SIGTERM, stop_worker)

    with lock_path.open("a") as lock:

        try:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            raise SystemExit(
                "Risk worker already running"
            )

        store = TelemetryStore()

        processor = RiskProcessor(
            store.connection,
            configuration
        )

        print("=" * 65)
        print("EDGE AI SECURE IoT GATEWAY")
        print("CONTINUOUS RISK INTELLIGENCE")
        print("=" * 65)

        print(
            "Risk policy:",
            configuration["policy_version"]
        )

        print("Model version:", version)

        print("Automatic quarantine: DISABLED")

        print("[READY] Risk intelligence worker operational")

        try:

            while running:

                cycle_started = time.monotonic()

                session = capture_session("zeek")

                if session:

                    now = datetime.now(timezone.utc)

                    cutoff = utc_string(
                        now - timedelta(
                            seconds=maximum_age
                        )
                    )

                    rows = store.connection.execute("""
                        SELECT
                            i.device_id,
                            i.window_end,
                            i.capture_session,
                            i.payload

                        FROM inference_results AS i

                        JOIN capture_quality AS q

                          ON q.sensor = 'zeek'

                         AND q.session_id = i.capture_session

                         AND q.status = 'validated'

                        WHERE i.capture_session = ?

                          AND i.window_end >= ?

                          AND i.model_version = ?

                          AND i.model_manifest_sha256 = ?

                          AND NOT EXISTS (

                              SELECT 1
                              FROM risk_results AS r

                              WHERE r.device_id = i.device_id

                                AND r.capture_session = i.capture_session

                                AND r.window_end = i.window_end

                                AND r.model_version = i.model_version

                                AND r.model_manifest_sha256 = i.model_manifest_sha256

                                AND r.policy_version = ?
                          )

                        ORDER BY
                            i.window_end,
                            i.device_id

                        LIMIT 500

                    """, (
                        session,
                        cutoff,
                        version,
                        manifest_hash,
                        configuration["policy_version"]
                    )).fetchall()

                    if rows and capture_session("zeek") == session:

                        results = []

                        with store.connection:

                            store.connection.execute(
                                "BEGIN IMMEDIATE"
                            )

                            quality = store.connection.execute("""
                                SELECT status
                                FROM capture_quality
                                WHERE sensor = 'zeek'
                                  AND session_id = ?
                            """, (session,)).fetchone()

                            if quality and quality[0] == "validated":

                                for row in rows:

                                    if not running:
                                        break

                                    inference = json.loads(
                                        row["payload"]
                                    )

                                    if (
                                        inference["device_id"] != row["device_id"]
                                        or inference["window_end"] != row["window_end"]
                                        or inference["capture_session"] != session
                                        or inference["model_version"] != version
                                        or inference["model_manifest_sha256"] != manifest_hash
                                    ):

                                        raise ValueError(
                                            "Inference identity mismatch"
                                        )

                                    result = processor.process(
                                        inference
                                    )

                                    if result is not None:

                                        results.append(result)

                        for result in results:

                            score = result["risk_score"]

                            score_text = (
                                f"{score:.2f}"
                                if score is not None
                                else "N/A"
                            )

                            print(
                                f"[RISK] "
                                f"{result['device_id']} "
                                f"score={score_text} "
                                f"level={result['risk_level'].upper()} "
                                f"persistence="
                                f"{result['consecutive_anomalous_windows']} "
                                f"containment="
                                f"{result['containment_candidate']}"
                            )

                elapsed = (
                    time.monotonic() - cycle_started
                )

                time.sleep(
                    max(0.1, interval - elapsed)
                )

        finally:

            store.close()

            print("[STOPPED] Risk intelligence worker")


if __name__ == "__main__":

    main()
