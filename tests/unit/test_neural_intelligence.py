import numpy as np
import pytest
import torch

from intelligence.models.autoencoder import (
    BehavioralAutoencoder,
    feature_tensor,
    train_autoencoder,
    reconstruction_scores
)

from intelligence.models.ensemble import (
    DeviceEnsemble
)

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

from gateway.features.schema import MODEL_FEATURES


CONFIG = {
    "hidden_dimensions": [8, 4],
    "latent_dimension": 2,
    "learning_rate": 0.01,
    "batch_size": 16,
    "epochs": 30
}


def sample_data():

    rng = np.random.default_rng(42)

    return rng.normal(
        0, 1, size=(100, 6)
    )


@pytest.fixture(scope="module")
def trained_model():

    return train_autoencoder(
        sample_data(),
        CONFIG
    )


def test_autoencoder_output_shape():

    model = BehavioralAutoencoder(
        6, [8, 4], 2
    )

    sample = torch.randn(10, 6)

    assert model(sample).shape == sample.shape


def test_latent_dimension():

    model = BehavioralAutoencoder(
        6, [8, 4], 2
    )

    assert model.encoder(
        torch.randn(10, 6)
    ).shape == (10, 2)


def test_invalid_latent_dimension():

    with pytest.raises(ValueError):

        BehavioralAutoencoder(
            6, [8, 4], 6
        )


def test_nonfinite_input_rejected():

    with pytest.raises(ValueError):

        feature_tensor([[1, np.nan]])


def test_empty_input_rejected():

    with pytest.raises(ValueError):

        feature_tensor(
            np.empty((0, 6))
        )


def test_training_loss_decreases(trained_model):

    _, history = trained_model

    assert len(history) == CONFIG["epochs"]

    assert history[-1] < history[0]


def test_reconstruction_score_shape(trained_model):

    model, _ = trained_model

    scores, errors = reconstruction_scores(
        model,
        sample_data()
    )

    assert scores.shape == (100,)

    assert errors.shape == (100, 6)


def test_reconstruction_scores_nonnegative(
    trained_model
):

    model, _ = trained_model

    scores, _ = reconstruction_scores(
        model,
        sample_data()
    )

    assert np.all(scores >= 0)


def test_wrong_dimension_rejected(trained_model):

    model, _ = trained_model

    with pytest.raises(ValueError):

        reconstruction_scores(
            model,
            np.zeros((5, 10))
        )


def test_state_dictionary_roundtrip(
    trained_model,
    tmp_path
):

    model, _ = trained_model

    path = tmp_path / "model.pt"

    torch.save(model.state_dict(), path)

    restored = BehavioralAutoencoder(
        **model.architecture()
    )

    restored.load_state_dict(
        torch.load(
            path,
            map_location="cpu",
            weights_only=True
        )
    )

    original, _ = reconstruction_scores(
        model,
        sample_data()
    )

    recovered, _ = reconstruction_scores(
        restored,
        sample_data()
    )

    np.testing.assert_allclose(
        original,
        recovered
    )


@pytest.fixture(scope="module")
def ensemble_fixture():

    rng = np.random.default_rng(42)

    data = np.zeros(
        (150, len(MODEL_FEATURES))
    )

    data[:, :6] = rng.normal(
        100, 5, size=(150, 6)
    )

    train = data[:100]

    calibration = data[100:125]

    testing = data[125:]

    processor = BehavioralPreprocessor().fit(
        train
    )

    models = ClassicalAnomalyModels({
        "random_seed": 42,
        "isolation_forest": {
            "n_estimators": 30,
            "max_samples": "auto",
            "contamination": "auto",
            "n_jobs": 1
        },
        "one_class_svm": {
            "kernel": "rbf",
            "gamma": "scale",
            "nu": 0.05
        }
    }).fit(processor.transform(train))

    raw = models.score(
        processor.transform(calibration)
    )

    calibrators = {
        name: EmpiricalScoreCalibrator().fit(scores)
        for name, scores in raw.items()
    }

    bundle = {
        "device_id": "IOT-TEST",
        "preprocessor": processor,
        "models": models,
        "calibrators": calibrators,
        "invariants": BehavioralInvariantDetector(
            processor
        )
    }

    neural, _ = train_autoencoder(
        processor.transform(train),
        CONFIG
    )

    neural_scores, _ = reconstruction_scores(
        neural,
        processor.transform(calibration)
    )

    neural_calibrator = (
        EmpiricalScoreCalibrator().fit(
            neural_scores
        )
    )

    ensemble = DeviceEnsemble(
        bundle,
        neural,
        neural_calibrator,
        {
            "isolation_forest": 1,
            "one_class_svm": 1,
            "autoencoder": 1
        }
    ).fit_calibration(calibration)

    return ensemble, testing


def test_ensemble_output_count(ensemble_fixture):

    ensemble, testing = ensemble_fixture

    assert len(
        ensemble.evaluate(testing)
    ) == len(testing)


def test_ensemble_score_bounds(ensemble_fixture):

    ensemble, testing = ensemble_fixture

    for result in ensemble.evaluate(testing):

        assert (
            0 <= result["ensemble_percentile"] <= 100
        )


def test_all_three_model_scores(ensemble_fixture):

    ensemble, testing = ensemble_fixture

    result = ensemble.evaluate(testing[:1])[0]

    assert set(result["model_percentiles"]) == {
        "isolation_forest",
        "one_class_svm",
        "autoencoder"
    }


def test_ensemble_invariant_detection(
    ensemble_fixture
):

    ensemble, testing = ensemble_fixture

    unusual = testing[:1].copy()

    unusual[0, 6] = 100

    result = ensemble.evaluate(unusual)[0]

    assert result["invariant_anomaly"]

    assert result["anomaly_detected"]


def test_reconstruction_explanations(
    ensemble_fixture
):

    ensemble, testing = ensemble_fixture

    result = ensemble.evaluate(testing[:1])[0]

    assert len(
        result["reconstruction_explanations"]
    ) == 3


def test_invalid_ensemble_weights(
    ensemble_fixture
):

    ensemble, _ = ensemble_fixture

    with pytest.raises(ValueError):

        DeviceEnsemble(
            ensemble.bundle,
            ensemble.autoencoder,
            ensemble.calibrators["autoencoder"],
            {
                "isolation_forest": -1,
                "one_class_svm": 1,
                "autoencoder": 1
            }
        )
