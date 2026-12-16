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

        if maximum_time_difference <= 0:
            raise ValueError("Invalid evidence time tolerance")

        self.maximum_time_difference = (
            maximum_time_difference
        )

    @staticmethod
    def endpoints(event):

        source = event.get("source") or {}
        destination = event.get("destination") or {}

        return (
            source.get("device_id"),
            destination.get("device_id"),
            source.get("port"),
            destination.get("port")
        )

    def qualify(
        self,
        event,
        alerts,
        zeek_session,
        suricata_session
    ):

        if event.get("sensor") != "zeek":
            return None

        if event.get("session_id") != zeek_session:
            return None

        if event.get("event_type") != "flow_end":
            return None

        source, destination, source_port, destination_port = (
            self.endpoints(event)
        )

        if not source or not destination:
            return None

        if source == destination:
            return None

        protocol = str(
            event.get("protocol") or ""
        ).lower()

        if not protocol:
            return None

        timestamp = parse_time(
            event["timestamp"]
        )

        matching = []

        for alert in alerts:

            if alert.get("sensor") != "suricata":
                continue

            if alert.get("session_id") != suricata_session:
                continue

            if alert.get("event_type") != "alert":
                continue

            signature = (
                alert.get("security") or {}
            ).get("signature_id")

            if signature not in QUALIFYING_SIGNATURES:
                continue

            if self.endpoints(alert) != (
                source,
                destination,
                source_port,
                destination_port
            ):
                continue

            alert_protocol = str(
                alert.get("protocol") or ""
            ).lower()

            if alert_protocol != protocol:
                continue

            difference = abs(
                (
                    parse_time(alert["timestamp"])
                    - timestamp
                ).total_seconds()
            )

            if difference > self.maximum_time_difference:
                continue

            matching.append(alert["event_id"])

        if not matching:
            return None

        return {
            "communication": CommunicationEvidence(
                evidence_id=event["event_id"],
                source_device=source,
                destination_device=destination,
                timestamp=event["timestamp"],
                protocol=protocol,
                capture_session=zeek_session,
                protocol_evidence=True
            ),

            "supporting_alert_ids": sorted(set(matching))
        }
