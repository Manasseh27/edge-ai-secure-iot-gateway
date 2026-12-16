import numpy as np

from intelligence.models.calibration import (
    EmpiricalScoreCalibrator
)

from intelligence.models.autoencoder import (
    reconstruction_scores
)


MODEL_NAMES = (
    "isolation_forest",
    "one_class_svm",
    "autoencoder"
)


class DeviceEnsemble:

    def __init__(
        self,
        classical_bundle,
        autoencoder,
        neural_calibrator,
        weights,
        anomaly_percentile=95
    ):

        self.bundle = classical_bundle

        self.autoencoder = autoencoder

        self.calibrators = {
            **classical_bundle["calibrators"],
            "autoencoder": neural_calibrator
        }

        self.weights = np.asarray(
            [weights[name] for name in MODEL_NAMES],
            dtype=np.float64
        )

        if (
            not np.isfinite(self.weights).all()
            or np.any(self.weights < 0)
            or self.weights.sum() <= 0
        ):

            raise ValueError("Invalid ensemble weights")

        self.weights /= self.weights.sum()

        self.ensemble_calibrator = (
            EmpiricalScoreCalibrator(
                anomaly_percentile
            )
        )

    def component_scores(self, values):

        processor = self.bundle["preprocessor"]

        matrix = processor.transform(values)

        raw = self.bundle["models"].score(
            matrix
        )

        neural_scores, errors = (
            reconstruction_scores(
                self.autoencoder,
                matrix
            )
        )

        raw["autoencoder"] = neural_scores

        percentiles = {

            name: self.calibrators[name].transform(
                raw[name]
            )

            for name in MODEL_NAMES

        }

        return raw, percentiles, errors

    def combined_scores(self, percentiles):

        matrix = np.column_stack([

            percentiles[name]

            for name in MODEL_NAMES

        ])

        return matrix @ self.weights

    def fit_calibration(self, values):

        _, percentiles, _ = (
            self.component_scores(values)
        )

        combined = self.combined_scores(
            percentiles
        )

        self.ensemble_calibrator.fit(
            combined
        )

        return self

    def evaluate(self, values):

        raw, percentiles, errors = (
            self.component_scores(values)
        )

        combined = self.combined_scores(
            percentiles
        )

        final_percentiles = (
            self.ensemble_calibrator.transform(
                combined
            )
        )

        statistical_flags = (
            self.ensemble_calibrator.predict(
                combined
            )
        )

        invariant_results = (
            self.bundle["invariants"].evaluate(
                values
            )
        )

        features = (
            self.bundle["preprocessor"]
            .variable_features
        )

        results = []

        for index in range(len(combined)):

            top_indices = np.argsort(
                errors[index]
            )[::-1][:3]

            invariant_flag = invariant_results[
                index
            ]["anomaly_detected"]

            results.append({
                "device_id": self.bundle["device_id"],

                "raw_scores": {
                    name: float(raw[name][index])
                    for name in MODEL_NAMES
                },

                "model_percentiles": {
                    name: float(
                        percentiles[name][index]
                    )
                    for name in MODEL_NAMES
                },

                "combined_score": float(
                    combined[index]
                ),

                "ensemble_percentile": float(
                    final_percentiles[index]
                ),

                "statistical_anomaly": bool(
                    statistical_flags[index]
                ),

                "invariant_anomaly": invariant_flag,

                "anomaly_detected": bool(
                    statistical_flags[index]
                    or invariant_flag
                ),

                "invariant_details": (
                    invariant_results[index]
                ),

                "reconstruction_explanations": [

                    {
                        "feature": features[position],
                        "squared_error": float(
                            errors[index, position]
                        )
                    }

                    for position in top_indices

                ]
            })

        return results
