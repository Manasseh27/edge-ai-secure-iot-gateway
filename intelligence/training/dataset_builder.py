import argparse
import csv
import hashlib
import json
import shutil
import tempfile
import yaml

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from gateway.telemetry.storage import TelemetryStore

from gateway.features.schema import MODEL_FEATURES

from gateway.features.window_engine import (
    capture_session,
    utc_string
)

from intelligence.training.baseline_boundary import (
    parse_timestamp,
    BOUNDARY_FILE
)

from intelligence.training.qualification import (
    qualify_vector
)

from intelligence.training.splitting import (
    chronological_split
)


ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(65536),
            b""
        ):

            digest.update(chunk)

    return digest.hexdigest()


def profile_features(vectors):

    if not vectors:
        return {}

    profile = {}

    for feature in MODEL_FEATURES:

        values = np.asarray(
            [vector[feature] for vector in vectors],
            dtype=np.float64
        )

        profile[feature] = {
            "minimum": float(np.min(values)),
            "maximum": float(np.max(values)),
            "mean": float(np.mean(values)),
            "standard_deviation": float(np.std(values)),
            "median": float(np.median(values)),
            "p05": float(np.percentile(values, 5)),
            "p95": float(np.percentile(values, 95)),
            "constant": bool(
                np.min(values) == np.max(values)
            )
        }

    return profile


def write_csv(path, vectors):

    columns = [
        "device_id",
        "window_start",
        "window_end",
        "capture_session"
    ] + list(MODEL_FEATURES)

    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=columns,
            extrasaction="ignore"
        )

        writer.writeheader()
        writer.writerows(vectors)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--export",
        action="store_true",
        help="Export dataset if readiness requirements pass"
    )

    args = parser.parse_args()

    config = yaml.safe_load(
        (ROOT / "config/baseline.yaml").read_text()
    )["baseline"]

    boundary = json.loads(
        BOUNDARY_FILE.read_text()
    )

    devices = yaml.safe_load(
        (ROOT / "config/devices.yaml").read_text()
    )["devices"]

    device_ids = [
        device["id"] for device in devices
    ]

    started = parse_timestamp(
        boundary["collection_started_at"]
    )

    target_end = started + timedelta(
        minutes=config["development_duration_minutes"]
    )

    now = datetime.now(timezone.utc)

    # Use a fixed experiment interval so repeated exports
    # do not silently produce different datasets.

    effective_end = min(
        target_end,
        now - timedelta(seconds=15)
    )

    session = boundary["capture_session"]

    current_zeek = capture_session("zeek")

    current_suricata = capture_session("suricata")

    sessions_unchanged = (
        current_zeek == session
        and current_suricata
        == boundary["suricata_session"]
    )

    store = TelemetryStore()

    qualified = {
        device_id: [] for device_id in device_ids
    }

    rejected = {
        device_id: Counter()
        for device_id in device_ids
    }

    raw_counts = Counter()

    try:

        db = store.connection

        db.execute("BEGIN")

        quality = db.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (session,)).fetchone()

        validated_capture = (
            quality is not None
            and quality[0] == "validated"
        )

        rows = db.execute("""
            SELECT device_id, payload
            FROM feature_vectors
            WHERE capture_session = ?
              AND window_start >= ?
              AND window_end <= ?
            ORDER BY device_id, window_end
        """, (
            session,
            utc_string(started),
            utc_string(effective_end)
        )).fetchall()

        db.rollback()

        for row in rows:

            device_id = row["device_id"]

            if device_id not in qualified:
                continue

            raw_counts[device_id] += 1

            vector = json.loads(row["payload"])

            passed, reasons = qualify_vector(
                vector,
                boundary
            )

            if passed:

                qualified[device_id].append(vector)

            else:

                rejected[device_id].update(reasons)

    finally:

        store.close()

    partitions = {}

    print("=" * 85)
    print("EDGE AI SECURE IoT GATEWAY")
    print("NORMAL BASELINE DATASET READINESS")
    print("=" * 85)

    print(f"Collection started: {utc_string(started)}")
    print(f"Target completion:  {utc_string(target_end)}")

    elapsed = max(
        0,
        (now - started).total_seconds()
    )

    print(f"Elapsed minutes: {elapsed / 60:.2f}")

    print(f"Validated Zeek capture: {validated_capture}")

    print(f"Capture sessions unchanged: {sessions_unchanged}")

    print("\n===== DATASET COVERAGE =====")

    print(
        f"{'Device':<12}"
        f"{'Raw':>8}"
        f"{'Qualified':>12}"
        f"{'Rejected':>12}"
        f"{'Train':>10}"
        f"{'Calibrate':>12}"
        f"{'Test':>8}"
    )

    enough_samples = True

    for device_id in device_ids:

        vectors = qualified[device_id]

        split = chronological_split(
            vectors,
            training_ratio=config["split"]["training"],
            calibration_ratio=config["split"]["calibration"],
            boundary_gap_seconds=config["split"][
                "boundary_gap_seconds"
            ]
        )

        partitions[device_id] = split

        print(
            f"{device_id:<12}"
            f"{raw_counts[device_id]:>8}"
            f"{len(vectors):>12}"
            f"{raw_counts[device_id] - len(vectors):>12}"
            f"{len(split['train']):>10}"
            f"{len(split['calibration']):>12}"
            f"{len(split['test']):>8}"
        )

        if (
            len(vectors)
            < config["minimum_samples_per_device"]
            or len(split["train"]) < 100
            or len(split["calibration"]) < 20
            or len(split["test"]) < 20
        ):

            enough_samples = False

    print("\n===== REJECTION REASONS =====")

    for device_id in device_ids:

        print(
            device_id,
            dict(rejected[device_id])
        )

    print("\n===== FEATURE VARIABILITY =====")

    for device_id in device_ids:

        profile = profile_features(
            partitions[device_id]["train"]
        )

        constant = [

            name

            for name, statistics in profile.items()

            if statistics["constant"]

        ]

        print(f"\n{device_id}")

        print(
            f"Variable features: "
            f"{len(profile) - len(constant)}/{len(profile)}"
        )

        print("Constant features:", constant)

    duration_complete = (
        now >= target_end + timedelta(seconds=15)
    )

    ready = (
        duration_complete
        and validated_capture
        and sessions_unchanged
        and enough_samples
    )

    print("\n===== READINESS =====")

    print(f"Collection duration complete: {duration_complete}")

    print(f"Minimum sample coverage met: {enough_samples}")

    print(f"Dataset export ready: {ready}")

    print("Model training approved: False")

    if not args.export:

        print("\n[INFO] Readiness report only; no dataset exported")

        return 0

    if not ready:

        print("\n[BLOCKED] Dataset readiness requirements not met")

        return 1

    output = ROOT / config["storage"]["directory"]

    output.mkdir(
        parents=True,
        exist_ok=True
    )

    version = config["dataset_version"]

    target = output / f"v{version}"

    if target.exists():

        raise RuntimeError(
            f"Dataset version already exists: {target}"
        )

    staging = Path(
        tempfile.mkdtemp(
            prefix=".baseline-",
            dir=output
        )
    )

    manifest = {
        "dataset_version": version,
        "created_at": utc_string(
            datetime.now(timezone.utc)
        ),
        "experiment": boundary,
        "collection_end": utc_string(target_end),
        "model_features": list(MODEL_FEATURES),
        "configuration": config,
        "training_approved": False,
        "devices": {},
        "files": {}
    }

    try:

        for device_id, split in partitions.items():

            directory = staging / device_id

            directory.mkdir()

            for partition, vectors in split.items():

                path = directory / f"{partition}.csv"

                write_csv(path, vectors)

                manifest["files"][
                    str(path.relative_to(staging))
                ] = sha256_file(path)

            profile_path = directory / "profile.json"

            profile_path.write_text(
                json.dumps(
                    profile_features(split["train"]),
                    indent=2,
                    allow_nan=False
                )
            )

            manifest["files"][
                str(profile_path.relative_to(staging))
            ] = sha256_file(profile_path)

            manifest["devices"][device_id] = {
                "raw_samples": raw_counts[device_id],
                "qualified_samples": len(
                    qualified[device_id]
                ),
                "rejection_reasons": dict(
                    rejected[device_id]
                ),
                "partitions": {
                    name: len(vectors)
                    for name, vectors in split.items()
                }
            }

        (staging / "manifest.json").write_text(
            json.dumps(
                manifest,
                indent=2,
                allow_nan=False
            )
        )

        # Preserve ownership for the invoking user when
        # database access requires elevated privileges.
        import os

        if os.geteuid() == 0:
            uid = os.environ.get("SUDO_UID")
            gid = os.environ.get("SUDO_GID")

            if uid is not None and gid is not None:
                uid, gid = int(uid), int(gid)

                for item in staging.rglob("*"):
                    os.chown(item, uid, gid)

                os.chown(staging, uid, gid)

        staging.rename(target)

    except BaseException:

        shutil.rmtree(
            staging,
            ignore_errors=True
        )

        raise

    print(f"\n[PASS] Dataset exported: {target}")

    print("[PASS] Dataset file hashes generated")

    print("[INFO] Training approval remains pending")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
