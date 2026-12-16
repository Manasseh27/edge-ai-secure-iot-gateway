import numpy as np

from sklearn.preprocessing import RobustScaler

from gateway.features.schema import MODEL_FEATURES


class BehavioralPreprocessor:

    def __init__(
        self,
        constant_tolerance=1e-9,
        minimum_variable_features=2
    ):

        self.constant_tolerance = constant_tolerance

        self.minimum_variable_features = (
            minimum_variable_features
        )

        self.feature_names = list(MODEL_FEATURES)

        self.scaler = RobustScaler()

        self.fitted = False

    def validate_matrix(self, values):

        matrix = np.asarray(
            values,
            dtype=np.float64
        )

        if matrix.ndim != 2:

            raise ValueError(
                "Expected a two-dimensional feature matrix"
            )

        if matrix.shape[1] != len(self.feature_names):

            raise ValueError(
                "Feature schema mismatch"
            )

        if matrix.shape[0] == 0:

            raise ValueError(
                "Empty feature matrix"
            )

        if not np.isfinite(matrix).all():

            raise ValueError(
                "Nonfinite feature values detected"
            )

        return matrix

    def fit(self, values):

        matrix = self.validate_matrix(values)

        ranges = np.ptp(
            matrix,
            axis=0
        )

        self.variable_mask = (
            ranges > self.constant_tolerance
        )

        self.constant_mask = (
            ~self.variable_mask
        )

        self.variable_features = [

            name

            for name, variable in zip(
                self.feature_names,
                self.variable_mask
            )

            if variable

        ]

        self.constant_features = [

            name

            for name, constant in zip(
                self.feature_names,
                self.constant_mask
            )

            if constant

        ]

        if (
            len(self.variable_features)
            < self.minimum_variable_features
        ):

            raise ValueError(
                "Insufficient variable features"
            )

        self.constant_values = np.median(
            matrix[:, self.constant_mask],
            axis=0
        )

        self.training_medians = np.median(
            matrix,
            axis=0
        )

        self.training_minimums = np.min(
            matrix,
            axis=0
        )

        self.training_maximums = np.max(
            matrix,
            axis=0
        )

        self.scaler.fit(
            matrix[:, self.variable_mask]
        )

        self.fitted = True

        return self

    def transform(self, values):

        if not self.fitted:

            raise RuntimeError(
                "Preprocessor has not been fitted"
            )

        matrix = self.validate_matrix(values)

        transformed = self.scaler.transform(
            matrix[:, self.variable_mask]
        )

        if not np.isfinite(transformed).all():

            raise ValueError(
                "Nonfinite transformed values"
            )

        return transformed

    def fit_transform(self, values):

        return self.fit(values).transform(values)

    def profile(self):

        if not self.fitted:

            raise RuntimeError(
                "Preprocessor has not been fitted"
            )

        return {
            "total_features": len(self.feature_names),
            "variable_features": self.variable_features,
            "constant_features": self.constant_features,
            "constant_values": {
                name: float(value)

                for name, value in zip(
                    self.constant_features,
                    self.constant_values
                )
            }
        }
