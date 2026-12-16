import argparse
import json
import shutil
import tempfile

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import torch
import yaml

from intelligence.models.autoencoder import (
    train_autoencoder,
    reconstruction_scores
)

from intelligence.models.calibration import (
    EmpiricalScoreCalibrator
)

from intelligence.models.ensemble import (
    DeviceEnsemble
)

from intelligence.training.train_classical import (
    load_matrix,
    validate_approval
)

from intelligence.training.dataset_validator import (
    validate_dataset
)

from intelligence.training.dataset_builder import (
    sha256_file
)


ROOT = Path(__file__).resolve().parents[2]


def verify_classical_artifacts(
    directory,
    dataset_hash,
    model_version,
    device_ids
):

    manifest = json.loads(
        (directory / "manifest.json").read_text()
    )

    if (
        manifest["dataset_manifest_sha256"]
        != dataset_hash
    ):

        raise ValueError(
            "Classical model dataset mismatch"
        )

    if manifest["model_version"] != model_version:
        raise ValueError(
            "Classical model version mismatch"
        )

    if set(manifest["devices"]) != set(device_ids):
        raise ValueError(
            "Classical device inventory mismatch"
        )

    expected_files = {

        f"{device}/{filename}"

        for device in device_ids

        for filename in (
            "models.joblib",
            "evaluation.json"
        )

    }

    if set(manifest["files"]) != expected_files:
        raise ValueError(
            "Classical artifact inventory mismatch"
        )

    for relative, digest in manifest["files"].items():

        path = directory / relative

        if not path.resolve().is_relative_to(
            directory.resolve()
        ):

            raise ValueError(
                "Invalid classical artifact path"
            )

        if sha256_file(path) != digest:

            raise ValueError(
                f"Classical artifact mismatch: {relative}"
            )

    print("[PASS] Classical artifact integrity verified")

    return manifest


def flag_report(flags):

    flags = np.asarray(
        flags,
        dtype=bool
    )

    count = int(flags.sum())

    return {
        "test_samples": len(flags),
        "flagged_normal_windows": count,
        "observed_normal_flag_rate": (
            count / len(flags)
        )
    }


def train_device(
    dataset,
    classical,
    output,
    device_id,
    configuration
):

    training = load_matrix(
        dataset / device_id / "train.csv"
    )

    calibration = load_matrix(
        dataset / device_id / "calibration.csv"
    )

    testing = load_matrix(
        dataset / device_id / "test.csv"
    )

    bundle = joblib.load(
        classical / device_id / "models.joblib"
    )

    if bundle["device_id"] != device_id:
        raise ValueError("Model identity mismatch")

    processor = bundle["preprocessor"]

    x_train = processor.transform(training)

    x_calibration = processor.transform(
        calibration
    )

    x_test = processor.transform(testing)

    model, history = train_autoencoder(
        x_train,
        configuration["autoencoder"],
        configuration["random_seed"]
    )

    calibration_errors, _ = (
        reconstruction_scores(
            model,
            x_calibration
        )
    )

    test_errors, _ = reconstruction_scores(
        model,
        x_test
    )

    percentile = configuration[
        "calibration"
    ]["anomaly_percentile"]

    neural_calibrator = (
        EmpiricalScoreCalibrator(percentile)
        .fit(calibration_errors)
    )

    weights = {

        name: configuration["ensemble"][
            f"{name}_weight"
        ]

        for name in (
            "isolation_forest",
            "one_class_svm",
            "autoencoder"
        )

    }

    ensemble = DeviceEnsemble(
        bundle,
        model,
        neural_calibrator,
        weights,
        percentile
    ).fit_calibration(calibration)

    results = ensemble.evaluate(testing)

    report = {
        "device_id": device_id,
        "architecture": model.architecture(),
        "training_samples": len(training),
        "calibration_samples": len(calibration),
        "test_samples": len(testing),

        "training": {
            "epochs": len(history),
            "initial_loss": history[0],
            "final_loss": history[-1],
            "loss_history": history
        },

        "autoencoder": {
            **flag_report(
                neural_calibrator.predict(
                    test_errors
                )
            ),
            "threshold": neural_calibrator.threshold,
            "mean_reconstruction_error": float(
                np.mean(test_errors)
            )
        },

        "ensemble": flag_report([
            result["statistical_anomaly"]
            for result in results
        ]),

        "ensemble_with_invariants": flag_report([
            result["anomaly_detected"]
            for result in results
        ])
    }

    directory = output / device_id

    directory.mkdir()

    torch.save(
        model.state_dict(),
        directory / "autoencoder.pt"
    )

    joblib.dump(
        {
            "architecture": model.architecture(),
            "neural_calibrator": neural_calibrator,
            "ensemble_calibrator": (
                ensemble.ensemble_calibrator
            ),
            "weights": weights
        },
        directory / "ensemble.joblib",
        compress=3
    )

    (directory / "evaluation.json").write_text(
        json.dumps(
            report,
            indent=2,
            allow_nan=False
        )
    )

    return report


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="datasets/baseline/v1.0.0"
    )

    args = parser.parse_args()

    dataset = Path(args.dataset).resolve()

    configuration = yaml.safe_load(
        (ROOT / "config/intelligence.yaml").read_text()
    )["intelligence"]

    validation = validate_dataset(dataset)

    approval = validate_approval(dataset)

    if (
        validation["dataset_version"]
        != configuration["dataset_version"]
    ):

        raise ValueError("Dataset version mismatch")

    output = (
        ROOT
        / configuration["storage"]["directory"]
    )

    version = configuration["model_version"]

    classical = output / f"classical-v{version}"

    target = output / f"ensemble-v{version}"

    if target.exists():

        raise RuntimeError(
            f"Ensemble version already exists: {target}"
        )

    verify_classical_artifacts(
        classical,
        approval["manifest_sha256"],
        version,
        validation["partitions"]
    )

    staging = Path(
        tempfile.mkdtemp(
            prefix=".ensemble-",
            dir=output
        )
    )

    manifest = {
        "model_version": version,
        "dataset_version": validation["dataset_version"],
        "dataset_manifest_sha256": approval[
            "manifest_sha256"
        ],
        "classical_manifest_sha256": sha256_file(
            classical / "manifest.json"
        ),
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "torch_version": str(torch.__version__),
        "development_only": True,
        "configuration": configuration,
        "devices": {},
        "files": {}
    }

    try:

        for device_id in sorted(
            validation["partitions"]
        ):

            print(f"\nTraining {device_id}...")

            report = train_device(
                dataset,
                classical,
                staging,
                device_id,
                configuration
            )

            manifest["devices"][device_id] = report

            for path in (
                staging / device_id
            ).iterdir():

                manifest["files"][
                    str(path.relative_to(staging))
                ] = sha256_file(path)

            print(json.dumps({
                "device_id": device_id,
                "architecture": report["architecture"],
                "initial_loss": report[
                    "training"
                ]["initial_loss"],
                "final_loss": report[
                    "training"
                ]["final_loss"],
                "autoencoder": report["autoencoder"],
                "ensemble": report["ensemble"],
                "ensemble_with_invariants": report[
                    "ensemble_with_invariants"
                ]
            }, indent=2))

            print(
                f"[PASS] {device_id}: "
                "Neural and ensemble training complete"
            )

        (staging / "manifest.json").write_text(
            json.dumps(
                manifest,
                indent=2,
                allow_nan=False
            )
        )

        staging.rename(target)

    except BaseException:

        shutil.rmtree(
            staging,
            ignore_errors=True
        )

        raise

    print("\n" + "=" * 70)
    print("[PASS] Neural ensemble training completed")
    print("Devices trained:", len(manifest["devices"]))
    print("Autoencoders trained:", len(manifest["devices"]))
    print("Total AI models:", len(manifest["devices"]) * 3)
    print("Artifacts:", target)
    print("=" * 70)

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
