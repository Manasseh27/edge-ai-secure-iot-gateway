import argparse
import json

from datetime import datetime, timezone
from pathlib import Path

from intelligence.training.dataset_validator import (
    validate_dataset
)

from intelligence.training.dataset_builder import (
    sha256_file
)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="datasets/baseline/v1.0.0"
    )

    parser.add_argument(
        "--approve-development-training",
        action="store_true",
        required=True
    )

    args = parser.parse_args()

    directory = Path(args.dataset).resolve()

    result = validate_dataset(directory)

    manifest_path = directory / "manifest.json"

    approval_path = directory / "training_approval.json"

    if approval_path.exists():

        raise SystemExit(
            "Approval already exists. "
            "Existing record preserved."
        )

    approval = {
        "dataset_version": result["dataset_version"],
        "manifest_sha256": sha256_file(manifest_path),
        "approved_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "training_approved": True,
        "approval_scope": "development_only",
        "production_approved": False,
        "verified_files": result["verified_files"],
        "total_samples": result["total_samples"],
        "devices": result["devices"]
    }

    with approval_path.open("x") as file:

        json.dump(
            approval,
            file,
            indent=2
        )

    print(json.dumps(approval, indent=2))

    print(
        "\n[PASS] Dataset approved for development training"
    )


if __name__ == "__main__":

    main()
