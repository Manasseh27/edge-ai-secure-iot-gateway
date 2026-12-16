from dataclasses import dataclass

from intelligence.training.baseline_boundary import (
    parse_timestamp
)


@dataclass
class PersistenceState:

    consecutive_windows: int = 0
    last_window_end: str | None = None


class PersistenceTracker:

    def __init__(self, maximum_gap_seconds=10):

        if maximum_gap_seconds <= 0:
            raise ValueError("Invalid persistence gap")

        self.maximum_gap_seconds = maximum_gap_seconds

        self.states = {}

    def update(
        self,
        device_id,
        session,
        window_end,
        anomaly,
        valid=True
    ):

        key = (device_id, session)

        state = self.states.setdefault(
            key,
            PersistenceState()
        )

        current = parse_timestamp(window_end)

        if state.last_window_end is not None:

            previous = parse_timestamp(
                state.last_window_end
            )

            gap = (current - previous).total_seconds()

            if gap <= 0:
                return state.consecutive_windows

            if gap > self.maximum_gap_seconds:
                state.consecutive_windows = 0

        if valid and anomaly:

            state.consecutive_windows += 1

        else:

            state.consecutive_windows = 0

        state.last_window_end = window_end

        return state.consecutive_windows
