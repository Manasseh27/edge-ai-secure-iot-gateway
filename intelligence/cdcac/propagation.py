import math


class PropagationScorer:

    def __init__(self, configuration):

        self.configuration = configuration

        for name in (
            "depth_weight",
            "temporal_weight",
            "minimum_time_spread_seconds",
            "maximum_score",
            "alert_threshold"
        ):

            value = configuration[name]

            if not math.isfinite(value) or value <= 0:
                raise ValueError(
                    f"Invalid propagation parameter: {name}"
                )

        if (
            configuration["alert_threshold"]
            > configuration["maximum_score"]
        ):
            raise ValueError("Invalid alert threshold")

    def calculate(self, depth, time_spread_seconds):

        if type(depth) is not int or depth < 2:
            raise ValueError("Invalid chain depth")

        if (
            not math.isfinite(time_spread_seconds)
            or time_spread_seconds < 0
        ):
            raise ValueError("Invalid time spread")

        effective_spread = max(
            time_spread_seconds,
            self.configuration[
                "minimum_time_spread_seconds"
            ]
        )

        raw_score = (
            depth
            * self.configuration["depth_weight"]

            + self.configuration["temporal_weight"]
            / effective_spread
        )

        bounded_score = min(
            raw_score,
            self.configuration["maximum_score"]
        )

        return {
            "raw_score": round(raw_score, 4),

            "score": round(bounded_score, 4),

            "alert_candidate": (
                bounded_score
                >= self.configuration["alert_threshold"]
            )
        }
