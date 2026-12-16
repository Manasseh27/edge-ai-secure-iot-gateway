import math

from dataclasses import dataclass, asdict
from datetime import datetime


def parse_time(value):

    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if result.tzinfo is None:
        raise ValueError("Timezone required")

    return result


@dataclass(frozen=True, slots=True)
class RiskObservation:

    observation_id: str
    device_id: str
    timestamp: str
    risk_score: float
    capture_session: str

    def __post_init__(self):

        parse_time(self.timestamp)

        if not self.observation_id:
            raise ValueError("Observation ID required")

        if not self.device_id:
            raise ValueError("Device ID required")

        if not self.capture_session:
            raise ValueError("Capture session required")

        if (
            not math.isfinite(self.risk_score)
            or not 0 <= self.risk_score <= 100
        ):
            raise ValueError("Invalid risk score")

    def to_dict(self):

        return asdict(self)


@dataclass(frozen=True, slots=True)
class CommunicationEvidence:

    evidence_id: str
    source_device: str
    destination_device: str
    timestamp: str
    protocol: str
    capture_session: str

    protocol_evidence: bool = False

    def __post_init__(self):

        parse_time(self.timestamp)

        if not all((
            self.evidence_id,
            self.source_device,
            self.destination_device,
            self.protocol,
            self.capture_session
        )):
            raise ValueError("Incomplete communication evidence")

        if type(self.protocol_evidence) is not bool:
            raise ValueError("Invalid protocol evidence")

    def to_dict(self):

        return asdict(self)


@dataclass(frozen=True, slots=True)
class CorrelationChain:

    observation_ids: tuple
    device_ids: tuple
    evidence_ids: tuple

    depth: int
    time_spread_seconds: float

    raw_propagation_score: float
    propagation_score: float

    alert_candidate: bool

    def to_dict(self):

        return asdict(self)
