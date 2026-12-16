import argparse
import json
import shutil
import tempfile

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import yaml

from gateway.features.schema import MODEL_FEATURES

from intelligence.models.preprocessor import (
    BehavioralPreprocessor
)

from intelligence.models.invariants import (
    BehavioralInvariantDetector
)

from intelligence.models.classical import (
    ClassicalAnomalyModels
)

from intelligence.models.calibration import (
    EmpiricalScoreCalibrator
)

from intelligence.training.dataset_validator import (
    validate_dataset
)

from intelligence.training.dataset_builder import (
    sha256_file
)


ROOT = Path(__file__).resolve().parents[2]


def load_matrix(path):

    frame = pd.read_csv(path)

    return frame[
        list(MODEL_FEATURES)
    ].to_numpy(dtype=np.float64)


def validate_approval(directory):

    approval = json.loads(
        (directory / "training_approval.json").read_text()
    )

    if approval.get("training_approved") is not True:

        raise ValueError(
            "Dataset training approval required"
        )

    if approval.get("approval_scope") != "development_only":

        raise ValueError(
            "Unexpected training approval scope"
        )

    if approval["manifest_sha256"] != sha256_file(
        directory / "manifest.json"
    ):

        raise ValueError(
            "Dataset manifest changed after approval"
        )

    return approval


def train_device(directory, configuration):

    training = load_matrix(
        directory / "train.csv"
    )

    calibration = load_matrix(
        directory / "calibration.csv"
    )

    testing = load_matrix(
        directory / "test.csv"
    )

    preprocessor = BehavioralPreprocessor(
        **{
            "constant_tolerance":
                configuration["preprocessing"][
                    "constant_tolerance"
                ],
            "minimum_variable_features":
                configuration["preprocessing"][
                    "minimum_variable_features"
                ]
        }
    )

    x_train = preprocessor.fit_transform(
        training
    )

    x_calibration = preprocessor.transform(
        calibration
    )

    x_test = preprocessor.transform(
        testing
    )

    invariants = BehavioralInvariantDetector(
        preprocessor,
        absolute_tolerance=configuration[
            "invariants"
        ]["absolute_tolerance"],
        relative_tolerance=configuration[
            "invariants"
        ]["relative_tolerance"]
    )

    models = ClassicalAnomalyModels(
        configuration
    ).fit(x_train)

    calibration_scores = models.score(
        x_calibration
    )

    test_scores = models.score(
        x_test
    )

    calibrators = {}

    evaluation = {}

    for name, scores in calibration_scores.items():

        calibrator = EmpiricalScoreCalibrator(
            configuration["calibration"][
                "anomaly_percentile"
            ]
        ).fit(scores)

        calibrators[name] = calibrator

        percentiles = calibrator.transform(
            test_scores[name]
        )

        predictions = calibrator.predict(
            test_scores[name]
        )

        flagged = int(np.sum(predictions))

        evaluation[name] = {
            "threshold": calibrator.threshold,
            "test_samples": len(testing),
            "flagged_normal_windows": flagged,
            "observed_normal_flag_rate": (
                flagged / len(testing)
            ),
            "mean_test_percentile": float(
                np.mean(percentiles)
            )
        }

    invariant_results = invariants.evaluate(
        testing
    )

    invariant_flags = sum(

        result["anomaly_detected"]

        for result in invariant_results

    )

    evaluation["invariants"] = {
        "test_samples": len(testing),
        "flagged_normal_windows": invariant_flags,
        "observed_normal_flag_rate": (
            invariant_flags / len(testing)
        )
    }

    bundle = {
        "device_id": directory.name,
        "model_version": configuration["model_version"],
        "feature_names": list(MODEL_FEATURES),
        "preprocessor": preprocessor,
        "models": models,
        "invariants": invariants,
        "calibrators": calibrators
    }

    report = {
        "device_id": directory.name,
        "training_samples": len(training),
        "calibration_samples": len(calibration),
        "test_samples": len(testing),
        "feature_profile": preprocessor.profile(),
        "evaluation": evaluation
    }

    return bundle, report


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

        raise ValueError(
            "Configured dataset version mismatch"
        )

    output = (
        ROOT
        / configuration["storage"]["directory"]
    )

    output.mkdir(
        parents=True,
        exist_ok=True
    )

    target = output / (
        f'classical-v{configuration["model_version"]}'
    )

    if target.exists():

        raise RuntimeError(
            f"Model version already exists: {target}"
        )

    staging = Path(
        tempfile.mkdtemp(
            prefix=".classical-",
            dir=output
        )
    )

    manifest = {
        "model_version": configuration["model_version"],
        "dataset_version": validation["dataset_version"],
        "dataset_manifest_sha256": approval[
            "manifest_sha256"
        ],
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "scikit_learn_version": sklearn.__version__,
        "numpy_version": np.__version__,
        "configuration": configuration,
        "development_only": True,
        "devices": {},
        "files": {}
    }

    try:

        for device_id in sorted(
            validation["partitions"]
        ):

            print(f"\nTraining {device_id}...")

            bundle, report = train_device(
                dataset / device_id,
                configuration
            )

            device_output = staging / device_id

            device_output.mkdir()

            model_path = device_output / "models.joblib"

            joblib.dump(
                bundle,
                model_path,
                compress=3
            )

            report_path = device_output / "evaluation.json"

            report_path.write_text(
                json.dumps(
                    report,
                    indent=2,
                    allow_nan=False
                )
            )

            for path in (
                model_path,
                report_path
            ):

                manifest["files"][
                    str(path.relative_to(staging))
                ] = sha256_file(path)

            manifest["devices"][device_id] = report

            print(json.dumps(
                report["evaluation"],
                indent=2
            ))

            print(
                f"[PASS] {device_id}: "
                "Isolation Forest and One-Class SVM trained"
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

    print("\n" + "=" * 75)

    print("[PASS] Classical model training completed")

    print(f"Devices trained: {len(manifest['devices'])}")

    print(
        f"AI models trained: "
        f"{len(manifest['devices']) * 2}"
    )

    print(f"Model artifacts: {target}")

    print("=" * 75)

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
