from dataclasses import dataclass, asdict


FEATURE_SCHEMA_VERSION = "1.0.0"


MODEL_FEATURES = (
    "tx_bytes",
    "rx_bytes",
    "total_bytes",
    "tx_packets",
    "rx_packets",
    "total_packets",
    "tx_bytes_per_second",
    "rx_bytes_per_second",
    "packets_per_second",
    "average_ip_packet_size",
    "tx_rx_byte_ratio",
    "observed_flows",
    "completed_flows",
    "unique_peers",
    "unique_destination_ports",
    "tcp_packet_ratio",
    "udp_packet_ratio",
    "protocol_diversity",
    "http_requests",
    "http_error_responses",
    "http_method_diversity",
    "dns_queries",
    "unique_dns_domains",
    "dns_failed_queries",
    "tls_observations",
    "unique_tls_server_names"
)


@dataclass(slots=True)
class DeviceFeatureVector:

    device_id: str
    window_start: str
    window_end: str
    window_seconds: int
    capture_session: str

    tx_bytes: int = 0
    rx_bytes: int = 0
    total_bytes: int = 0

    tx_packets: int = 0
    rx_packets: int = 0
    total_packets: int = 0

    tx_bytes_per_second: float = 0.0
    rx_bytes_per_second: float = 0.0
    packets_per_second: float = 0.0

    average_ip_packet_size: float = 0.0
    tx_rx_byte_ratio: float = 0.0

    observed_flows: int = 0
    completed_flows: int = 0

    unique_peers: int = 0
    unique_destination_ports: int = 0

    tcp_packet_ratio: float = 0.0
    udp_packet_ratio: float = 0.0
    protocol_diversity: int = 0

    http_requests: int = 0
    http_error_responses: int = 0
    http_method_diversity: int = 0

    dns_queries: int = 0
    unique_dns_domains: int = 0
    dns_failed_queries: int = 0

    tls_observations: int = 0
    unique_tls_server_names: int = 0

    ids_alerts: int = 0
    unique_ids_signatures: int = 0

    traffic_observations: int = 0
    baseline_observations: int = 0
    missing_counter_observations: int = 0
    counter_regression_observations: int = 0

    quality_status: str = "unverified"

    training_eligible: bool = False

    schema_version: str = FEATURE_SCHEMA_VERSION

    def to_dict(self):

        return asdict(self)

    def model_vector(self):

        if not self.training_eligible:

            raise ValueError(
                "Feature vector is not training eligible"
            )

        return [
            float(getattr(self, name))
            for name in MODEL_FEATURES
        ]
