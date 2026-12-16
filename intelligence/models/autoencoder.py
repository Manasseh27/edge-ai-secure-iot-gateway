import numpy as np
import torch

from torch import nn
from torch.utils.data import DataLoader, TensorDataset


class BehavioralAutoencoder(nn.Module):

    def __init__(
        self,
        input_dimension,
        hidden_dimensions=(16, 8),
        latent_dimension=4
    ):

        super().__init__()

        if not hidden_dimensions:
            raise ValueError("Hidden dimensions required")

        if not 0 < latent_dimension < input_dimension:
            raise ValueError("Invalid latent dimension")

        self.input_dimension = input_dimension

        self.hidden_dimensions = list(
            hidden_dimensions
        )

        self.latent_dimension = latent_dimension

        encoder_dimensions = [
            input_dimension,
            *hidden_dimensions,
            latent_dimension
        ]

        decoder_dimensions = [
            latent_dimension,
            *reversed(hidden_dimensions),
            input_dimension
        ]

        self.encoder = self.build_layers(
            encoder_dimensions
        )

        self.decoder = self.build_layers(
            decoder_dimensions
        )

    @staticmethod
    def build_layers(dimensions):

        layers = []

        for index in range(len(dimensions) - 1):

            layers.append(
                nn.Linear(
                    dimensions[index],
                    dimensions[index + 1]
                )
            )

            if index < len(dimensions) - 2:
                layers.append(nn.ReLU())

        return nn.Sequential(*layers)

    def forward(self, values):

        return self.decoder(
            self.encoder(values)
        )

    def architecture(self):

        return {
            "input_dimension": self.input_dimension,
            "hidden_dimensions": self.hidden_dimensions,
            "latent_dimension": self.latent_dimension
        }


def feature_tensor(values):

    matrix = np.asarray(
        values,
        dtype=np.float32
    )

    if (
        matrix.ndim != 2
        or matrix.shape[0] == 0
        or matrix.shape[1] == 0
        or not np.isfinite(matrix).all()
    ):

        raise ValueError(
            "Invalid neural feature matrix"
        )

    return torch.from_numpy(matrix)


def train_autoencoder(
    values,
    configuration,
    seed=42
):

    torch.manual_seed(seed)

    torch.set_num_threads(2)

    torch.use_deterministic_algorithms(True)

    tensor = feature_tensor(values)

    model = BehavioralAutoencoder(
        input_dimension=tensor.shape[1],
        hidden_dimensions=configuration[
            "hidden_dimensions"
        ],
        latent_dimension=configuration[
            "latent_dimension"
        ]
    )

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=configuration["learning_rate"]
    )

    generator = torch.Generator()

    generator.manual_seed(seed)

    loader = DataLoader(
        TensorDataset(tensor),
        batch_size=configuration["batch_size"],
        shuffle=True,
        generator=generator,
        num_workers=0
    )

    loss_function = nn.MSELoss()

    history = []

    model.train()

    for epoch in range(configuration["epochs"]):

        total_loss = 0.0

        for (batch,) in loader:

            optimizer.zero_grad()

            reconstructed = model(batch)

            loss = loss_function(
                reconstructed,
                batch
            )

            if not torch.isfinite(loss):
                raise RuntimeError(
                    "Nonfinite training loss"
                )

            loss.backward()

            optimizer.step()

            total_loss += (
                loss.item() * len(batch)
            )

        epoch_loss = total_loss / len(tensor)

        history.append(epoch_loss)

        if (
            epoch == 0
            or (epoch + 1) % 25 == 0
        ):

            print(
                f"Epoch {epoch + 1:03d}/"
                f"{configuration['epochs']:03d} "
                f"loss={epoch_loss:.8f}"
            )

    model.eval()

    return model, history


def reconstruction_scores(model, values):

    tensor = feature_tensor(values)

    if tensor.shape[1] != model.input_dimension:
        raise ValueError(
            "Neural feature dimension mismatch"
        )

    model.eval()

    with torch.inference_mode():

        reconstructed = model(tensor)

        errors = (
            (reconstructed - tensor) ** 2
        )

        scores = errors.mean(dim=1)

    if not torch.isfinite(scores).all():
        raise ValueError(
            "Nonfinite reconstruction scores"
        )

    return (
        scores.cpu().numpy(),
        errors.cpu().numpy()
    )
