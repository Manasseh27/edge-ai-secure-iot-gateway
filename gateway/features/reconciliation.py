import math

from gateway.features.accounting import COUNTERS


MAX_SHORT_FLOW_SECONDS = 5.0


def reconcile_completed_flow(
    event,
    result,
    previously_accounted
):

    if event.event_type != "flow_end":
        return False

    if not result.closed:
        return False

    if result.counter_regressions:
        return False

    if result.missing_counters:
        return False

    duration = event.metrics.get("duration")

    if (
        isinstance(duration, bool)
        or not isinstance(duration, (int, float))
        or not math.isfinite(duration)
        or duration < 0
        or duration > MAX_SHORT_FLOW_SECONDS
    ):

        return False

    final_counters = {}

    for name in COUNTERS:

        value = event.metrics.get(name)

        if type(value) is not int or value < 0:
            return False

        final_counters[name] = value

    corrections = {}

    for name in COUNTERS:

        already_accounted = previously_accounted.get(
            name, 0
        )

        current_delta = getattr(result, name)

        missing = (
            final_counters[name]
            - already_accounted
            - current_delta
        )

        if missing < 0:
            return False

        corrections[name] = missing

    for name, correction in corrections.items():

        setattr(
            result,
            name,
            getattr(result, name) + correction
        )

    result.baseline = False

    return any(corrections.values())
