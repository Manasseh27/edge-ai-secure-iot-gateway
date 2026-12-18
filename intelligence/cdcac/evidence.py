import math

from collections import defaultdict
from datetime import timedelta

from intelligence.cdcac.schema import (
    CommunicationEvidence,
    parse_time
)


QUALIFYING_SIGNATURES = frozenset({
    1000002,
    1000003,
    1000004
})


class EvidenceQualifier:

    def __init__(
        self,
        maximum_time_difference=10
    ):

        if (
            isinstance(maximum_time_difference, bool)
            or not isinstance(
                maximum_time_difference,
                (int, float)
            )
            or not math.isfinite(maximum_time_difference)
            or maximum_time_difference <= 0
        ):
            raise ValueError(
                "Invalid evidence time tolerance"
            )

        self.maximum_time_difference = (
            maximum_time_difference
        )

    @staticmethod
    def endpoints(event):

        source = event.get("source") or {}
        destination = event.get("destination") or {}

        if not isinstance(source, dict):
            return None

        if not isinstance(destination, dict):
            return None

        return (
            source.get("device_id"),
            destination.get("device_id"),
            source.get("port"),
            destination.get("port")
        )

    @staticmethod
    def protocol(event):

        value = event.get("protocol")

        if not isinstance(value, str):
            return ""

        return value.strip().lower()

    @staticmethod
    def valid_endpoints(endpoints):

        if endpoints is None:
            return False

        source, destination, sport, dport = endpoints

        return (
            isinstance(source, str)
            and bool(source)
            and isinstance(destination, str)
            and bool(destination)
            and source != destination
            and type(sport) is int
            and type(dport) is int
            and 0 <= sport <= 65535
            and 0 <= dport <= 65535
        )

    @staticmethod
    def safe_timestamp(value):

        if not isinstance(value, str):
            return None

        try:
            return parse_time(value)

        except (
            ValueError,
            TypeError,
            OverflowError
        ):
            return None

    @staticmethod
    def flow_duration(event):

        metrics = event.get("metrics") or {}

        if not isinstance(metrics, dict):
            return None

        duration = metrics.get("duration", 0)

        if (
            isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(duration)
            or duration < 0
        ):
            return None

        return duration

    def build_alert_index(
        self,
        alerts,
        suricata_session
    ):

        index = defaultdict(list)

        for alert in alerts:

            if not isinstance(alert, dict):
                continue

            if alert.get("sensor") != "suricata":
                continue

            if alert.get("session_id") != suricata_session:
                continue

            if alert.get("event_type") != "alert":
                continue

            security = alert.get("security") or {}

            if not isinstance(security, dict):
                continue

            signature = security.get("signature_id")

            if (
                type(signature) is not int
                or signature not in QUALIFYING_SIGNATURES
            ):
                continue

            endpoints = self.endpoints(alert)

            if not self.valid_endpoints(endpoints):
                continue

            protocol = self.protocol(alert)

            if not protocol:
                continue

            timestamp = self.safe_timestamp(
                alert.get("timestamp")
            )

            event_id = alert.get("event_id")

            if (
                timestamp is None
                or not isinstance(event_id, str)
                or not event_id
            ):
                continue

            key = (
                suricata_session,
                *endpoints,
                protocol
            )

            index[key].append(
                (timestamp, event_id)
            )

        for records in index.values():
            records.sort()

        return index

    def qualify_indexed(
        self,
        event,
        alert_index,
        zeek_session,
        suricata_session
    ):

        if not isinstance(event, dict):
            return None

        if event.get("sensor") != "zeek":
            return None

        if event.get("session_id") != zeek_session:
            return None

        if event.get("event_type") != "flow_end":
            return None

        endpoints = self.endpoints(event)

        if not self.valid_endpoints(endpoints):
            return None

        source, destination, _, _ = endpoints

        protocol = self.protocol(event)

        if not protocol:
            return None

        event_id = event.get("event_id")

        if not isinstance(event_id, str) or not event_id:
            return None

        start = self.safe_timestamp(
            event.get("timestamp")
        )

        duration = self.flow_duration(event)

        if start is None or duration is None:
            return None

        try:

            tolerance = timedelta(
                seconds=self.maximum_time_difference
            )

            end = start + timedelta(seconds=duration)

            lower = start - tolerance
            upper = end + tolerance

        except OverflowError:
            return None

        key = (
            suricata_session,
            *endpoints,
            protocol
        )

        matching = [
            (timestamp, alert_id)
            for timestamp, alert_id
            in alert_index.get(key, ())
            if lower <= timestamp <= upper
        ]

        if not matching:
            return None

        # Use the earliest qualifying alert timestamp,
        # rather than assuming the connection start
        # represents the suspicious activity.

        evidence_time = min(
            timestamp
            for timestamp, _ in matching
        )

        return {
            "communication": CommunicationEvidence(
                evidence_id=event_id,
                source_device=source,
                destination_device=destination,
                timestamp=evidence_time.isoformat(),
                protocol=protocol,
                capture_session=zeek_session,
                protocol_evidence=True
            ),

            "supporting_alert_ids": sorted({
                alert_id
                for _, alert_id in matching
            })
        }

    def qualify(
        self,
        event,
        alerts,
        zeek_session,
        suricata_session
    ):

        alert_index = self.build_alert_index(
            alerts,
            suricata_session
        )

        return self.qualify_indexed(
            event,
            alert_index,
            zeek_session,
            suricata_session
        )
