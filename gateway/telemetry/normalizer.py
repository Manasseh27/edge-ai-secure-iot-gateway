from gateway.telemetry.schema import (
    TelemetryEvent,
    normalize_timestamp,
    generate_event_id
)

from gateway.telemetry.registry import DeviceRegistry


ZEEK_STREAMS = {
    "conn": "flow_end",
    "iot_flow_stats": "flow_update",
    "http": "http",
    "dns": "dns",
    "ssl": "tls"
}


def select_fields(record, fields):
    return {
        key: record[key]
        for key in fields
        if key in record
    }


def normalize_protocol(value):

    if value is None:
        return None

    return str(value).lower()


class TelemetryNormalizer:

    def __init__(self, registry=None):
        self.registry = (
            registry
            if registry is not None
            else DeviceRegistry()
        )

    def normalize(
        self,
        sensor,
        stream,
        session_id,
        record
    ):

        if not isinstance(record, dict):
            raise ValueError(
                "Telemetry record must be an object"
            )

        if not session_id:
            raise ValueError(
                "Capture session ID required"
            )

        if sensor == "zeek":
            return self.normalize_zeek(
                stream,
                session_id,
                record
            )

        if sensor == "suricata":
            return self.normalize_suricata(
                stream,
                session_id,
                record
            )

        raise ValueError(
            f"Unsupported sensor: {sensor}"
        )

    def normalize_zeek(
        self,
        stream,
        session_id,
        record
    ):

        if stream not in ZEEK_STREAMS:
            raise ValueError(
                f"Unsupported Zeek stream: {stream}"
            )

        source = self.registry.endpoint(
            record.get("id.orig_h"),
            record.get("id.orig_p")
        )

        destination = self.registry.endpoint(
            record.get("id.resp_h"),
            record.get("id.resp_p")
        )

        metrics = {}
        attributes = {}

        if stream in ("conn", "iot_flow_stats"):

            metrics = select_fields(
                record,
                (
                    "duration",
                    "orig_pkts",
                    "resp_pkts",
                    "orig_ip_bytes",
                    "resp_ip_bytes",
                    "orig_bytes",
                    "resp_bytes",
                    "missed_bytes"
                )
            )

            attributes = select_fields(
                record,
                (
                    "service",
                    "conn_state",
                    "history",
                    "local_orig",
                    "local_resp"
                )
            )

            attributes["accounting_source"] = True
            attributes["counter_mode"] = "cumulative"

        elif stream == "http":

            attributes = select_fields(
                record,
                (
                    "method",
                    "host",
                    "status_code",
                    "request_body_len",
                    "response_body_len",
                    "trans_depth"
                )
            )

        elif stream == "dns":

            attributes = select_fields(
                record,
                (
                    "query",
                    "qtype_name",
                    "rcode_name",
                    "rejected",
                    "answers"
                )
            )

        elif stream == "ssl":

            attributes = select_fields(
                record,
                (
                    "version",
                    "cipher",
                    "server_name",
                    "established",
                    "resumed"
                )
            )

        return TelemetryEvent(
            event_id=generate_event_id(
                "zeek",
                stream,
                session_id,
                record
            ),
            session_id=session_id,
            timestamp=normalize_timestamp(
                record["ts"]
            ),
            sensor="zeek",
            stream=stream,
            event_type=ZEEK_STREAMS[stream],
            flow_id=record.get("uid"),
            protocol=normalize_protocol(
                record.get("proto")
            ),
            source=source,
            destination=destination,
            metrics=metrics,
            attributes=attributes
        )

    def normalize_suricata(
        self,
        stream,
        session_id,
        record
    ):

        event_type = record.get("event_type")

        if not event_type:
            raise ValueError(
                "Suricata event_type missing"
            )

        source = self.registry.endpoint(
            record.get("src_ip"),
            record.get("src_port")
        )

        destination = self.registry.endpoint(
            record.get("dest_ip"),
            record.get("dest_port")
        )

        metrics = {}
        security = {}

        attributes = {
            "accounting_source": False
        }

        if event_type == "alert":

            alert = record.get("alert", {})

            security = select_fields(
                alert,
                (
                    "signature_id",
                    "signature",
                    "severity",
                    "category",
                    "action",
                    "gid",
                    "rev"
                )
            )

        elif event_type == "flow":

            flow = record.get("flow", {})

            metrics = select_fields(
                flow,
                (
                    "pkts_toserver",
                    "pkts_toclient",
                    "bytes_toserver",
                    "bytes_toclient",
                    "age"
                )
            )

            attributes.update(
                select_fields(
                    flow,
                    (
                        "state",
                        "reason",
                        "alerted",
                        "start",
                        "end"
                    )
                )
            )

        elif event_type == "http":

            attributes.update(
                select_fields(
                    record.get("http", {}),
                    (
                        "hostname",
                        "http_method",
                        "status",
                        "protocol",
                        "length"
                    )
                )
            )

        elif event_type == "dns":

            attributes["dns"] = record.get(
                "dns", {}
            )

        elif event_type == "tls":

            attributes.update(
                select_fields(
                    record.get("tls", {}),
                    (
                        "version",
                        "sni",
                        "subject",
                        "issuerdn"
                    )
                )
            )

        elif event_type == "stats":

            stats = record.get("stats", {})

            attributes["uptime"] = stats.get(
                "uptime"
            )

            attributes["capture"] = stats.get(
                "capture", {}
            )

            attributes["decoder"] = stats.get(
                "decoder", {}
            )

        flow_id = record.get("flow_id")

        return TelemetryEvent(
            event_id=generate_event_id(
                "suricata",
                stream,
                session_id,
                record
            ),
            session_id=session_id,
            timestamp=normalize_timestamp(
                record["timestamp"]
            ),
            sensor="suricata",
            stream=stream,
            event_type=event_type,
            flow_id=(
                str(flow_id)
                if flow_id is not None
                else None
            ),
            protocol=normalize_protocol(
                record.get("proto")
            ),
            source=source,
            destination=destination,
            metrics=metrics,
            security=security,
            attributes=attributes
        )
