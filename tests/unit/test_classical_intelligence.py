import numpy as np
import pytest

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


def training_data():

    rng = np.random.default_rng(42)

    matrix = np.zeros(
        (100, len(MODEL_FEATURES))
    )

    matrix[:, :3] = rng.normal(
        100,
        5,
        size=(100, 3)
    )

    return matrix


def configuration():

    return {
        "random_seed": 42,
        "isolation_forest": {
            "n_estimators": 50,
            "max_samples": "auto",
            "contamination": "auto",
            "n_jobs": 1
        },
        "one_class_svm": {
            "kernel": "rbf",
            "gamma": "scale",
            "nu": 0.05
        }
    }


def test_variable_feature_selection():

    processor = BehavioralPreprocessor().fit(
        training_data()
    )

    assert len(processor.variable_features) == 3

    assert len(processor.constant_features) == 23


def test_preprocessing_shape():

    transformed = BehavioralPreprocessor().fit_transform(
        training_data()
    )

    assert transformed.shape == (100, 3)


def test_nonfinite_features_rejected():

    matrix = training_data()

    matrix[0, 0] = np.nan

    with pytest.raises(ValueError):

        BehavioralPreprocessor().fit(matrix)


def test_wrong_feature_schema_rejected():

    with pytest.raises(ValueError):

        BehavioralPreprocessor().fit(
            np.zeros((100, 5))
        )


def test_transform_before_fit_rejected():

    with pytest.raises(RuntimeError):

        BehavioralPreprocessor().transform(
            training_data()
        )


def test_constant_dataset_rejected():

    with pytest.raises(ValueError):

        BehavioralPreprocessor().fit(
            np.zeros((100, len(MODEL_FEATURES)))
        )


def test_normal_invariants():

    matrix = training_data()

    processor = BehavioralPreprocessor().fit(
        matrix
    )

    detector = BehavioralInvariantDetector(
        processor
    )

    assert not detector.evaluate(
        matrix[:1]
    )[0]["anomaly_detected"]


def test_changed_invariant_detected():

    matrix = training_data()

    processor = BehavioralPreprocessor().fit(
        matrix
    )

    detector = BehavioralInvariantDetector(
        processor
    )

    sample = matrix[:1].copy()

    sample[0, 3] = 10

    result = detector.evaluate(sample)[0]

    assert result["anomaly_detected"]

    assert result["violation_count"] == 1


def test_model_training():

    matrix = BehavioralPreprocessor().fit_transform(
        training_data()
    )

    models = ClassicalAnomalyModels(
        configuration()
    ).fit(matrix)

    scores = models.score(matrix)

    assert len(scores["isolation_forest"]) == 100

    assert len(scores["one_class_svm"]) == 100


def test_anomaly_score_direction():

    matrix = BehavioralPreprocessor().fit_transform(
        training_data()
    )

    models = ClassicalAnomalyModels(
        configuration()
    ).fit(matrix)

    normal = np.zeros((1, 3))

    unusual = np.full((1, 3), 50.0)

    normal_scores = models.score(normal)

    unusual_scores = models.score(unusual)

    for name in normal_scores:

        assert (
            unusual_scores[name][0]
            > normal_scores[name][0]
        )


def test_calibration_bounds():

    calibrator = EmpiricalScoreCalibrator().fit(
        [1, 2, 3, 4, 5]
    )

    scores = calibrator.transform(
        [-100, 3, 100]
    )

    assert scores[0] == 0

    assert scores[-1] == 100


def test_calibration_monotonicity():

    calibrator = EmpiricalScoreCalibrator().fit(
        [1, 2, 3, 4, 5]
    )

    scores = calibrator.transform(
        [1, 2, 3, 4, 5]
    )

    assert np.all(np.diff(scores) >= 0)


def test_calibration_prediction():

    calibrator = EmpiricalScoreCalibrator().fit(
        [1, 2, 3, 4, 5]
    )

    assert calibrator.predict([100])[0]

    assert not calibrator.predict([0])[0]


def test_calibration_tied_scores():

    calibrator = EmpiricalScoreCalibrator().fit(
        [5, 5, 5, 5]
    )

    assert calibrator.transform([5])[0] == 50
