from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
import hashlib
import json
import math


SCHEMA_VERSION = "1.0"


def normalize_timestamp(value):
    if isinstance(value, bool):
        raise ValueError("Invalid boolean timestamp")

    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError("Invalid numeric timestamp")

        timestamp = datetime.fromtimestamp(
            value,
            tz=timezone.utc
        )

    elif isinstance(value, str):
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            raise ValueError("Timestamp timezone missing")

        timestamp = timestamp.astimezone(timezone.utc)

    else:
        raise ValueError("Unsupported timestamp format")

    return timestamp.isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def generate_event_id(sensor, stream, session_id, record):
    canonical = json.dumps(
        {
            "sensor": sensor,
            "stream": stream,
            "session_id": session_id,
            "record": record
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class Endpoint:
    ip: str | None = None
    port: int | None = None
    device_id: str | None = None
    device_name: str | None = None
    device_type: str | None = None


@dataclass(frozen=True, slots=True)
class TelemetryEvent:
    event_id: str
    session_id: str
    timestamp: str
    sensor: str
    stream: str
    event_type: str

    flow_id: str | None = None
    protocol: str | None = None

    source: Endpoint = field(
        default_factory=Endpoint
    )

    destination: Endpoint = field(
        default_factory=Endpoint
    )

    metrics: dict[str, Any] = field(
        default_factory=dict
    )

    security: dict[str, Any] = field(
        default_factory=dict
    )

    attributes: dict[str, Any] = field(
        default_factory=dict
    )

    schema_version: str = SCHEMA_VERSION

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False
        )
