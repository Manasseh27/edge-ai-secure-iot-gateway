import json

from collections import Counter
from datetime import datetime, timedelta, timezone

from gateway.telemetry.storage import TelemetryStore
from gateway.features.window_engine import (
    capture_session,
    utc_string
)


DEVICES = {
    "IOT-001": "IP Camera",
    "IOT-002": "HVAC Controller",
    "IOT-003": "Smart Lock",
    "IOT-004": "Network Printer",
    "IOT-005": "File Server"
}


def main():

    store = TelemetryStore()

    try:

        db = store.connection

        session = capture_session("zeek")

        if not session:
            raise RuntimeError("Zeek session unavailable")

        cutoff = utc_string(
            datetime.now(timezone.utc)
            - timedelta(minutes=5)
        )

        print("=" * 85)
        print("EDGE AI SECURE IoT GATEWAY")
        print("SHORT-LIVED FLOW ACCOUNTING ANALYSIS")
        print("=" * 85)

        print(f"Capture session: {session}")
        print(f"Observation start: {cutoff}")

        print("\n===== 1. DEVICE APPLICATION ACTIVITY =====")

        for row in db.execute("""
            SELECT
                source_device,
                COUNT(*) AS requests
            FROM events
            WHERE sensor = 'zeek'
              AND session_id = ?
              AND event_type = 'http'
              AND timestamp >= ?
            GROUP BY source_device
            ORDER BY source_device
        """, (session, cutoff)):

            print(dict(row))

        print("\n===== 2. RAW FLOW COUNTERS =====")

        rows = db.execute("""
            SELECT
                event_id,
                flow_id,
                event_type,
                source_device,
                destination_device,
                protocol,
                payload
            FROM events
            WHERE sensor = 'zeek'
              AND session_id = ?
              AND event_type IN (
                  'flow_update',
                  'flow_end'
              )
              AND timestamp >= ?
            ORDER BY rowid
        """, (session, cutoff)).fetchall()

        flows = {}

        for row in rows:

            if not row["flow_id"]:
                continue

            flow = flows.setdefault(
                row["flow_id"],
                {
                    "source": row["source_device"],
                    "destination": row["destination_device"],
                    "protocol": row["protocol"],
                    "updates": 0,
                    "ends": 0,
                    "max_packets": 0,
                    "max_bytes": 0,
                    "accounted_packets": 0,
                    "accounted_bytes": 0,
                    "baselines": 0,
                    "deltas": 0,
                    "missing": 0,
                    "regressions": 0
                }
            )

            event = json.loads(row["payload"])
            metrics = event.get("metrics") or {}

            if row["event_type"] == "flow_update":
                flow["updates"] += 1
            else:
                flow["ends"] += 1

            packets = (
                (metrics.get("orig_pkts") or 0)
                + (metrics.get("resp_pkts") or 0)
            )

            ip_bytes = (
                (metrics.get("orig_ip_bytes") or 0)
                + (metrics.get("resp_ip_bytes") or 0)
            )

            flow["max_packets"] = max(
                flow["max_packets"],
                packets
            )

            flow["max_bytes"] = max(
                flow["max_bytes"],
                ip_bytes
            )

        print(f"Observed flow records: {len(rows)}")
        print(f"Distinct observed flows: {len(flows)}")

        print("\n===== 3. PERSISTENT ACCOUNTING DELTAS =====")

        deltas = db.execute("""
            SELECT flow_id, payload
            FROM traffic_deltas
            WHERE session_id = ?
              AND timestamp >= ?
        """, (session, cutoff)).fetchall()

        for row in deltas:

            flow = flows.get(row["flow_id"])

            if flow is None:
                continue

            delta = json.loads(row["payload"])

            flow["accounted_packets"] += (
                delta.get("orig_pkts", 0)
                + delta.get("resp_pkts", 0)
            )

            flow["accounted_bytes"] += (
                delta.get("orig_ip_bytes", 0)
                + delta.get("resp_ip_bytes", 0)
            )

            flow["deltas"] += 1

            flow["baselines"] += int(
                bool(delta.get("baseline"))
            )

            flow["missing"] += int(
                bool(delta.get("missing_counters"))
            )

            flow["regressions"] += int(
                bool(delta.get("counter_regressions"))
            )

        print(f"Stored delta records: {len(deltas)}")

        print("\n===== 4. PER-DEVICE FLOW COVERAGE =====")

        for device_id, name in DEVICES.items():

            selected = [
                flow for flow in flows.values()
                if flow["source"] == device_id
            ]

            completed = [
                flow for flow in selected
                if flow["ends"] > 0
            ]

            zero_accounted = [
                flow for flow in completed
                if flow["max_packets"] > 0
                and flow["accounted_packets"] == 0
            ]

            print(f"\n{device_id} | {name}")
            print(f"  Originated flows: {len(selected)}")
            print(f"  Completed flows: {len(completed)}")
            print(
                "  Completed flows with zero accounting: "
                f"{len(zero_accounted)}"
            )

            print(
                "  Protocols:",
                dict(Counter(
                    flow["protocol"]
                    for flow in selected
                ))
            )

        print("\n===== 5. COMPLETED TCP FLOW SAMPLES =====")

        tcp_flows = [
            (uid, flow)
            for uid, flow in flows.items()
            if flow["protocol"] == "tcp"
            and flow["ends"] > 0
        ]

        # Prioritize flows exhibiting the observed issue.

        tcp_flows.sort(
            key=lambda item: (
                item[1]["max_packets"] > 0
                and item[1]["accounted_packets"] == 0
            ),
            reverse=True
        )

        for uid, flow in tcp_flows[:15]:

            print(f"\nFlow: {uid}")
            print(
                json.dumps(
                    flow,
                    indent=2
                )
            )

        print("\n===== 6. ACCOUNTING ISSUE SUMMARY =====")

        print(
            "Completed TCP flows:",
            len(tcp_flows)
        )

        print(
            "TCP flows with positive raw counters "
            "but zero accounted packets:",
            sum(
                flow["max_packets"] > 0
                and flow["accounted_packets"] == 0
                for _, flow in tcp_flows
            )
        )

        print(
            "TCP flows with missing counter observations:",
            sum(
                flow["missing"] > 0
                for _, flow in tcp_flows
            )
        )

        print(
            "TCP flows with counter regressions:",
            sum(
                flow["regressions"] > 0
                for _, flow in tcp_flows
            )
        )

        print("=" * 85)

    finally:

        store.close()


if __name__ == "__main__":
    main()
