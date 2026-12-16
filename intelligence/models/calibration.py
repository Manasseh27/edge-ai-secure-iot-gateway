import numpy as np


class EmpiricalScoreCalibrator:

    def __init__(self, anomaly_percentile=95):

        if not 0 < anomaly_percentile < 100:

            raise ValueError(
                "Invalid anomaly percentile"
            )

        self.anomaly_percentile = anomaly_percentile

        self.fitted = False

    def fit(self, scores):

        values = np.asarray(
            scores,
            dtype=np.float64
        )

        if (
            values.ndim != 1
            or len(values) < 2
            or not np.isfinite(values).all()
        ):

            raise ValueError(
                "Invalid calibration scores"
            )

        self.reference = np.sort(values)

        self.threshold = float(
            np.percentile(
                values,
                self.anomaly_percentile
            )
        )

        self.fitted = True

        return self

    def transform(self, scores):

        if not self.fitted:

            raise RuntimeError(
                "Calibrator has not been fitted"
            )

        values = np.asarray(
            scores,
            dtype=np.float64
        )

        if not np.isfinite(values).all():

            raise ValueError(
                "Invalid anomaly scores"
            )

        lower = np.searchsorted(
            self.reference,
            values,
            side="left"
        )

        upper = np.searchsorted(
            self.reference,
            values,
            side="right"
        )

        ranks = (lower + upper) / 2.0

        return (
            ranks / len(self.reference)
        ) * 100.0

    def predict(self, scores):

        if not self.fitted:

            raise RuntimeError(
                "Calibrator has not been fitted"
            )

        values = np.asarray(
            scores,
            dtype=np.float64
        )

        if not np.isfinite(values).all():

            raise ValueError(
                "Invalid anomaly scores"
            )

        return values > self.threshold
