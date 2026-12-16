import numpy as np

from sklearn.ensemble import IsolationForest

from sklearn.svm import OneClassSVM


class ClassicalAnomalyModels:

    def __init__(self, configuration):

        self.configuration = configuration

        forest = configuration["isolation_forest"]

        svm = configuration["one_class_svm"]

        self.isolation_forest = IsolationForest(
            n_estimators=forest["n_estimators"],
            max_samples=forest["max_samples"],
            contamination=forest["contamination"],
            n_jobs=forest["n_jobs"],
            random_state=configuration["random_seed"]
        )

        self.one_class_svm = OneClassSVM(
            kernel=svm["kernel"],
            gamma=svm["gamma"],
            nu=svm["nu"]
        )

        self.fitted = False

    def validate_matrix(self, values):

        matrix = np.asarray(
            values,
            dtype=np.float64
        )

        if (
            matrix.ndim != 2
            or matrix.shape[0] == 0
            or matrix.shape[1] == 0
        ):

            raise ValueError(
                "Invalid model feature matrix"
            )

        if not np.isfinite(matrix).all():

            raise ValueError(
                "Nonfinite model inputs"
            )

        return matrix

    def fit(self, values):

        matrix = self.validate_matrix(values)

        self.isolation_forest.fit(matrix)

        self.one_class_svm.fit(matrix)

        self.fitted = True

        return self

    def score(self, values):

        if not self.fitted:

            raise RuntimeError(
                "Anomaly models have not been fitted"
            )

        matrix = self.validate_matrix(values)

        forest_scores = (
            -self.isolation_forest.score_samples(
                matrix
            )
        )

        svm_scores = (
            -self.one_class_svm.decision_function(
                matrix
            )
        )

        return {
            "isolation_forest": forest_scores,
            "one_class_svm": svm_scores
        }
