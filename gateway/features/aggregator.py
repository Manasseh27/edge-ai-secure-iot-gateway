from collections import Counter
from math import log2

from gateway.features.schema import DeviceFeatureVector


def safe_divide(numerator, denominator):

    return numerator / denominator if denominator else 0.0


class BehavioralAggregator:

    def __init__(
        self,
        device_id,
        window_start,
        window_end,
        window_seconds,
        capture_session
    ):

        if window_seconds <= 0:

            raise ValueError(
                "Window duration must be positive"
            )

        self.vector = DeviceFeatureVector(
            device_id=device_id,
            window_start=window_start,
            window_end=window_end,
            window_seconds=window_seconds,
            capture_session=capture_session
        )

        self.peers = set()
        self.destination_ports = set()

        self.flows = set()
        self.completed = set()

        self.protocol_packets = Counter()

        self.http_methods = set()
        self.dns_domains = set()
        self.tls_names = set()
        self.ids_signatures = set()

        self.seen_deltas = set()
        self.seen_events = set()

    def add_traffic(self, delta):

        if delta["session_id"] != self.vector.capture_session:
            return

        device = self.vector.device_id

        source = delta.get("source_device")
        destination = delta.get("destination_device")

        if device not in (source, destination):
            return

        event_id = delta["event_id"]

        if event_id in self.seen_deltas:
            return

        self.seen_deltas.add(event_id)

        orig_bytes = delta.get("orig_ip_bytes", 0)
        resp_bytes = delta.get("resp_ip_bytes", 0)

        orig_packets = delta.get("orig_pkts", 0)
        resp_packets = delta.get("resp_pkts", 0)

        if source == device:

            self.vector.tx_bytes += orig_bytes
            self.vector.rx_bytes += resp_bytes

            self.vector.tx_packets += orig_packets
            self.vector.rx_packets += resp_packets

            if destination and destination != device:
                self.peers.add(destination)

        else:

            self.vector.tx_bytes += resp_bytes
            self.vector.rx_bytes += orig_bytes

            self.vector.tx_packets += resp_packets
            self.vector.rx_packets += orig_packets

            if source and source != device:
                self.peers.add(source)

        flow_id = delta.get("flow_id")

        if flow_id:

            self.flows.add(flow_id)

            if delta.get("closed"):

                self.completed.add(flow_id)

        protocol = delta.get("protocol")

        packets = orig_packets + resp_packets

        if protocol and packets > 0:

            self.protocol_packets[
                protocol.lower()
            ] += packets

        self.vector.traffic_observations += 1

        if delta.get("baseline"):

            self.vector.baseline_observations += 1

        if delta.get("missing_counters"):

            self.vector.missing_counter_observations += 1

        if delta.get("counter_regressions"):

            self.vector.counter_regression_observations += 1

    def add_event(self, event):

        device = self.vector.device_id

        source = event.get("source") or {}
        destination = event.get("destination") or {}

        source_id = source.get("device_id")
        destination_id = destination.get("device_id")

        if device not in (source_id, destination_id):
            return

        sensor = event.get("sensor")

        if (
            sensor == "zeek"
            and event.get("session_id")
            != self.vector.capture_session
        ):
            return

        event_id = event["event_id"]

        if event_id in self.seen_events:
            return

        self.seen_events.add(event_id)

        event_type = event.get("event_type")

        attributes = event.get("attributes") or {}
        metrics = event.get("metrics") or {}

        fields = {
            **attributes,
            **metrics
        }

        # Zeek is the primary source for application features.
        # Suricata contributes independent IDS alerts.

        if sensor == "zeek":

            if source_id == device:

                port = destination.get("port")

                if (
                    type(port) is int
                    and 0 <= port <= 65535
                ):

                    self.destination_ports.add(port)

            if source_id != device:
                return

            if event_type == "http":

                self.vector.http_requests += 1

                method = fields.get("method")

                if method:

                    self.http_methods.add(
                        str(method).upper()
                    )

                status = fields.get("status_code")

                if (
                    type(status) is int
                    and status >= 400
                ):

                    self.vector.http_error_responses += 1

            elif event_type == "dns":

                query = fields.get("query")

                if query:

                    self.vector.dns_queries += 1

                    self.dns_domains.add(
                        str(query).lower().rstrip(".")
                    )

                    rcode = fields.get("rcode_name")

                    if rcode and rcode != "NOERROR":

                        self.vector.dns_failed_queries += 1

            elif event_type == "tls":

                self.vector.tls_observations += 1

                server_name = fields.get("server_name")

                if server_name:

                    self.tls_names.add(
                        str(server_name).lower()
                    )

        elif (
            sensor == "suricata"
            and event_type == "alert"
        ):

            self.vector.ids_alerts += 1

            security = event.get("security") or {}

            signature = security.get("signature_id")

            if signature is not None:

                self.ids_signatures.add(signature)

    def finalize(
        self,
        complete_window=False,
        validated_session=False,
        minimum_observations=3
    ):

        vector = self.vector

        vector.total_bytes = (
            vector.tx_bytes + vector.rx_bytes
        )

        vector.total_packets = (
            vector.tx_packets + vector.rx_packets
        )

        vector.tx_bytes_per_second = safe_divide(
            vector.tx_bytes,
            vector.window_seconds
        )

        vector.rx_bytes_per_second = safe_divide(
            vector.rx_bytes,
            vector.window_seconds
        )

        vector.packets_per_second = safe_divide(
            vector.total_packets,
            vector.window_seconds
        )

        vector.average_ip_packet_size = safe_divide(
            vector.total_bytes,
            vector.total_packets
        )

        vector.tx_rx_byte_ratio = log2(
            (vector.tx_bytes + 1)
            / (vector.rx_bytes + 1)
        )

        vector.observed_flows = len(self.flows)

        vector.completed_flows = len(self.completed)

        vector.unique_peers = len(self.peers)

        vector.unique_destination_ports = len(
            self.destination_ports
        )

        protocol_total = sum(
            self.protocol_packets.values()
        )

        vector.tcp_packet_ratio = safe_divide(
            self.protocol_packets["tcp"],
            protocol_total
        )

        vector.udp_packet_ratio = safe_divide(
            self.protocol_packets["udp"],
            protocol_total
        )

        vector.protocol_diversity = len(
            self.protocol_packets
        )

        vector.http_method_diversity = len(
            self.http_methods
        )

        vector.unique_dns_domains = len(
            self.dns_domains
        )

        vector.unique_tls_server_names = len(
            self.tls_names
        )

        vector.unique_ids_signatures = len(
            self.ids_signatures
        )

        if not validated_session:

            vector.quality_status = "unverified"

        elif (
            vector.missing_counter_observations > 0
            or vector.counter_regression_observations > 0
        ):

            vector.quality_status = "degraded"

        elif not complete_window:

            vector.quality_status = "warming_up"

        elif (
            vector.traffic_observations
            < minimum_observations
        ):

            vector.quality_status = "insufficient_data"

        else:

            vector.quality_status = "candidate"

        # Training remains disabled until the live window
        # coverage and accounting reconciliation are validated.

        vector.training_eligible = False

        return vector
