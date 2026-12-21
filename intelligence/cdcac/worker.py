import fcntl
import signal
import time

from datetime import datetime, timezone
from pathlib import Path

import yaml

from gateway.telemetry.storage import (
    TelemetryStore,
    DEFAULT_DATABASE
)

from gateway.features.window_engine import capture_session

from intelligence.training.dataset_builder import sha256_file

from intelligence.cdcac.adapter import LiveCorrelationAdapter

from intelligence.cdcac.processor import CorrelationProcessor

from intelligence.cdcac.storage import CorrelationStorage
from intelligence.cdcac.incidents import IncidentStore
from intelligence.cdcac.incident_pipeline import persist_cycle


ROOT = Path(__file__).resolve().parents[2]

running = True


def stop_worker(signum, frame):

    global running

    running = False


def load_config(filename, key):

    return yaml.safe_load(
        (ROOT / "config" / filename).read_text()
    )[key]


def main():

    configuration = load_config(
        "cdcac.yaml", "cdcac"
    )

    intelligence = load_config(
        "intelligence.yaml", "intelligence"
    )

    risk = load_config(
        "risk.yaml", "risk"
    )

    version = intelligence["model_version"]

    manifest_hash = sha256_file(
        ROOT
        / intelligence["storage"]["directory"]
        / f"ensemble-v{version}"
        / "manifest.json"
    )

    interval = configuration[
        "processing"
    ]["interval_seconds"]

    if interval <= 0:
        raise ValueError("Invalid processing interval")

    signal.signal(signal.SIGTERM, stop_worker)

    signal.signal(signal.SIGINT, stop_worker)

    lock_path = DEFAULT_DATABASE.with_name(
        "cdcac-worker.lock"
    )

    with lock_path.open("a") as lock:

        try:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            raise SystemExit(
                "CDCAC worker already running"
            )

        store = TelemetryStore()

        adapter = LiveCorrelationAdapter(
            store.connection,
            configuration
        )

        processor = CorrelationProcessor(
            configuration
        )

        storage = CorrelationStorage(
            store.connection
        )

        incidents = IncidentStore(
            store.connection,
            episode_gap_seconds=configuration[
                "correlation"
            ]["temporal_window_seconds"]
        )

        identity = {
            "model_version": version,
            "model_manifest_sha256": manifest_hash,
            "policy_version": risk["policy_version"]
        }

        print("=" * 70)
        print("EDGE AI SECURE IoT GATEWAY")
        print("LIVE CDCAC CORRELATION ENGINE")
        print("=" * 70)

        print("[READY] CDCAC worker operational")
        print("Automatic quarantine: DISABLED")

        try:

            while running:

                started = time.monotonic()

                zeek_session = capture_session("zeek")

                suricata_session = capture_session("suricata")

                if zeek_session and suricata_session:

                    now = datetime.now(timezone.utc)

                    evidence = adapter.load(
                        zeek_session,
                        suricata_session,
                        version,
                        manifest_hash,
                        risk["policy_version"],
                        now
                    )

                    snapshot = processor.process(
                        evidence,
                        zeek_session,
                        suricata_session,
                        now
                    )

                    if (
                        capture_session("zeek") == zeek_session
                        and capture_session("suricata") == suricata_session
                    ):

                        persistence = persist_cycle(
                            store.connection,
                            storage,
                            incidents,
                            snapshot,
                            evidence,
                            identity
                        )

                        latency = (
                            time.monotonic() - started
                        ) * 1000

                        print(
                            f"[CDCAC] "
                            f"status={snapshot['status']} "
                            f"nodes={snapshot['node_count']} "
                            f"edges={snapshot['edge_count']} "
                            f"chains={snapshot['chain_count']} "
                            f"candidates={snapshot['alert_candidate_count']} "
                            f"incidents_created={persistence['created']} "
                            f"incidents_updated={persistence['consolidated']} "
                            f"duplicates={persistence['duplicate']} "
                            f"cycle={latency:.2f}ms"
                        )

                else:

                    print(
                        "[WAITING] Capture sensors unavailable"
                    )

                elapsed = time.monotonic() - started

                time.sleep(
                    max(0.1, interval - elapsed)
                )

        finally:

            store.close()

            print("[STOPPED] CDCAC worker")


if __name__ == "__main__":

    main()
