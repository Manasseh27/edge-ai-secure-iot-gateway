import numpy as np


class BehavioralInvariantDetector:

    def __init__(
        self,
        preprocessor,
        absolute_tolerance=1e-9,
        relative_tolerance=1e-6
    ):

        if not preprocessor.fitted:

            raise ValueError(
                "Fitted preprocessor required"
            )

        self.preprocessor = preprocessor

        self.absolute_tolerance = absolute_tolerance

        self.relative_tolerance = relative_tolerance

    def evaluate(self, values):

        matrix = self.preprocessor.validate_matrix(
            values
        )

        observed = matrix[
            :,
            self.preprocessor.constant_mask
        ]

        expected = (
            self.preprocessor.constant_values
        )

        deviations = ~np.isclose(
            observed,
            expected,
            atol=self.absolute_tolerance,
            rtol=self.relative_tolerance
        )

        results = []

        for row_index in range(len(matrix)):

            violations = []

            for feature_index, changed in enumerate(
                deviations[row_index]
            ):

                if not changed:

                    continue

                violations.append({
                    "feature": (
                        self.preprocessor
                        .constant_features[feature_index]
                    ),
                    "expected": float(
                        expected[feature_index]
                    ),
                    "observed": float(
                        observed[
                            row_index,
                            feature_index
                        ]
                    )
                })

            results.append({
                "violation_count": len(violations),
                "invariant_count": len(expected),
                "anomaly_detected": bool(violations),
                "violations": violations
            })

        return results
