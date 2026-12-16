import json

from pathlib import Path

import joblib
import torch

from gateway.features.schema import MODEL_FEATURES

from intelligence.models.autoencoder import (
    BehavioralAutoencoder
)

from intelligence.models.ensemble import (
    DeviceEnsemble
)

from intelligence.training.dataset_builder import (
    sha256_file
)

from intelligence.training.train_ensemble import (
    verify_classical_artifacts
)


ROOT = Path(__file__).resolve().parents[2]


class ModelRegistry:

    def __init__(
        self,
        version="1.0.0",
        artifact_directory=None
    ):

        self.version = version

        self.root = Path(
            artifact_directory
            or ROOT / "artifacts/models"
        ).resolve()

        self.classical_directory = (
            self.root / f"classical-v{version}"
        )

        self.ensemble_directory = (
            self.root / f"ensemble-v{version}"
        )

        self.models = {}

        self.manifest_hash = None

    def verify_ensemble_artifacts(self):

        manifest_path = (
            self.ensemble_directory / "manifest.json"
        )

        manifest = json.loads(
            manifest_path.read_text()
        )

        if manifest["model_version"] != self.version:
            raise ValueError("Ensemble version mismatch")

        expected_devices = {
            "IOT-001",
            "IOT-002",
            "IOT-003",
            "IOT-004",
            "IOT-005"
        }

        if set(manifest["devices"]) != expected_devices:
            raise ValueError("Ensemble device inventory mismatch")

        expected_files = {
            f"{device}/{filename}"
            for device in expected_devices
            for filename in (
                "autoencoder.pt",
                "ensemble.joblib",
                "evaluation.json"
            )
        }

        if set(manifest["files"]) != expected_files:
            raise ValueError("Ensemble artifact inventory mismatch")

        classical_manifest = (
            self.classical_directory / "manifest.json"
        )

        if sha256_file(classical_manifest) != (
            manifest["classical_manifest_sha256"]
        ):
            raise ValueError("Classical manifest mismatch")

        verify_classical_artifacts(
            self.classical_directory,
            manifest["dataset_manifest_sha256"],
            self.version,
            expected_devices
        )

        for relative, digest in manifest["files"].items():

            path = self.ensemble_directory / relative

            if not path.resolve().is_relative_to(
                self.ensemble_directory.resolve()
            ):
                raise ValueError("Invalid artifact path")

            if sha256_file(path) != digest:
                raise ValueError(
                    f"Artifact integrity failure: {relative}"
                )

        self.manifest_hash = sha256_file(manifest_path)

        return manifest

    def load(self):

        manifest = self.verify_ensemble_artifacts()

        torch.set_num_threads(2)

        loaded = {}

        for device_id in sorted(manifest["devices"]):

            classical_path = (
                self.classical_directory
                / device_id
                / "models.joblib"
            )

            directory = (
                self.ensemble_directory / device_id
            )

            bundle = joblib.load(classical_path)

            metadata = joblib.load(
                directory / "ensemble.joblib"
            )

            if bundle["device_id"] != device_id:
                raise ValueError("Model identity mismatch")

            if bundle["model_version"] != self.version:
                raise ValueError("Classical model version mismatch")

            if bundle["feature_names"] != list(MODEL_FEATURES):
                raise ValueError("Model feature schema mismatch")

            neural = BehavioralAutoencoder(
                **metadata["architecture"]
            )

            if neural.input_dimension != len(
                bundle["preprocessor"].variable_features
            ):
                raise ValueError("Neural feature dimension mismatch")

            neural.load_state_dict(
                torch.load(
                    directory / "autoencoder.pt",
                    map_location="cpu",
                    weights_only=True
                )
            )

            neural.eval()

            ensemble = DeviceEnsemble(
                bundle,
                neural,
                metadata["neural_calibrator"],
                metadata["weights"]
            )

            ensemble.ensemble_calibrator = (
                metadata["ensemble_calibrator"]
            )

            if not ensemble.ensemble_calibrator.fitted:
                raise ValueError("Uncalibrated ensemble")

            loaded[device_id] = ensemble

            print(f"[PASS] Loaded intelligence for {device_id}")

        self.models = loaded

        return self

    def get(self, device_id):

        if device_id not in self.models:
            raise KeyError(
                f"No trained model for {device_id}"
            )

        return self.models[device_id]
