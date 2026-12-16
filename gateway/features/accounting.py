from dataclasses import dataclass, field
from datetime import datetime, timedelta


COUNTERS = (
    "orig_pkts",
    "resp_pkts",
    "orig_ip_bytes",
    "resp_ip_bytes"
)


@dataclass(slots=True)
class FlowState:

    counters: dict = field(default_factory=dict)

    timestamp: str | None = None

    closed: bool = False


@dataclass(slots=True)
class TrafficDelta:

    event_id: str
    session_id: str
    flow_id: str
    timestamp: str

    source_device: str | None
    destination_device: str | None

    protocol: str | None

    orig_pkts: int = 0
    resp_pkts: int = 0

    orig_ip_bytes: int = 0
    resp_ip_bytes: int = 0

    baseline: bool = False
    closed: bool = False

    counter_regressions: tuple = ()

    missing_counters: tuple = ()


def observation_timestamp(event):

    timestamp = datetime.fromisoformat(
        event.timestamp.replace("Z", "+00:00")
    )

    if event.event_type == "flow_end":

        duration = event.metrics.get("duration")

        if (
            isinstance(duration, (int, float))
            and not isinstance(duration, bool)
            and duration >= 0
        ):

            timestamp += timedelta(
                seconds=duration
            )

    return timestamp.isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


class FlowAccounting:

    def __init__(self):

        self.flows = {}

    def process(self, event):

        if event.sensor != "zeek":
            return None

        if event.event_type not in (
            "flow_update",
            "flow_end"
        ):
            return None

        if not event.flow_id:
            return None

        key = (
            event.session_id,
            event.flow_id
        )

        timestamp = observation_timestamp(event)

        counters = {}

        missing = []

        for name in COUNTERS:

            value = event.metrics.get(name)

            if (
                type(value) is int
                and value >= 0
            ):

                counters[name] = value

            else:

                missing.append(name)

        if not counters:
            return None

        state = self.flows.get(key)

        first_observation = state is None

        if first_observation:

            state = FlowState()

            self.flows[key] = state

        if state.closed:
            return None

        increments = {}

        regressions = []

        for name, current in counters.items():

            previous = state.counters.get(name)

            if previous is None:

                increments[name] = 0

                state.counters[name] = current

            elif current < previous:

                increments[name] = 0

                regressions.append(name)

            else:

                increments[name] = (
                    current - previous
                )

                state.counters[name] = current

        if (
            state.timestamp is None
            or timestamp > state.timestamp
        ):

            state.timestamp = timestamp

        closed = event.event_type == "flow_end"

        if closed:

            state.closed = True

        return TrafficDelta(

            event_id=event.event_id,

            session_id=event.session_id,

            flow_id=event.flow_id,

            timestamp=timestamp,

            source_device=event.source.device_id,

            destination_device=(
                event.destination.device_id
            ),

            protocol=event.protocol,

            orig_pkts=increments.get(
                "orig_pkts", 0
            ),

            resp_pkts=increments.get(
                "resp_pkts", 0
            ),

            orig_ip_bytes=increments.get(
                "orig_ip_bytes", 0
            ),

            resp_ip_bytes=increments.get(
                "resp_ip_bytes", 0
            ),

            baseline=first_observation,

            closed=closed,

            counter_regressions=tuple(
                regressions
            ),

            missing_counters=tuple(
                missing
            )
        )
