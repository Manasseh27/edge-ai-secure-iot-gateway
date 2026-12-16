import json

from datetime import datetime, timezone
from pathlib import Path

from gateway.features.window_engine import (
    capture_session,
    utc_string
)


ROOT = Path(__file__).resolve().parents[2]

RUNTIME = ROOT / "runtime"

CORRECTION_FILE = (
    RUNTIME / "accounting_fix_timestamp.txt"
)

BOUNDARY_FILE = (
    RUNTIME / "baseline_boundary.json"
)


def parse_timestamp(value):

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        raise ValueError("Timezone required")

    return timestamp.astimezone(timezone.utc)


def main():

    if BOUNDARY_FILE.exists():

        raise SystemExit(
            "Baseline boundary already exists. "
            "Existing experiment preserved."
        )

    correction = parse_timestamp(
        CORRECTION_FILE.read_text().strip()
    )

    session = capture_session("zeek")

    if not session:

        raise RuntimeError(
            "Active Zeek capture required"
        )

    suricata_session = capture_session("suricata")

    if not suricata_session:

        raise RuntimeError(
            "Active Suricata capture required"
        )

    now = datetime.now(timezone.utc)

    if now <= correction:

        raise RuntimeError(
            "Invalid accounting correction timestamp"
        )

    boundary = {
        "dataset_version": "1.0.0",
        "experiment_type": "normal_behavior",
        "capture_session": session,
        "suricata_session": suricata_session,
        "accounting_corrected_at": utc_string(
            correction
        ),
        "collection_started_at": utc_string(now),
        "training_approved": False
    }

    RUNTIME.mkdir(
        parents=True,
        exist_ok=True
    )

    with BOUNDARY_FILE.open("x") as file:

        json.dump(
            boundary,
            file,
            indent=2
        )

    print("=" * 70)
    print("EDGE AI SECURE IoT GATEWAY")
    print("NORMAL BASELINE EXPERIMENT BOUNDARY")
    print("=" * 70)

    print(json.dumps(boundary, indent=2))

    print("\n[PASS] Baseline experiment boundary established")


if __name__ == "__main__":
    main()
