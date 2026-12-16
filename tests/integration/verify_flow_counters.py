import json
import time
import subprocess

from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

LOG_FILE = ROOT / "logs/zeek/iot_flow_stats.log"

CAMERA_IP = "10.10.10.11"
SERVER_IP = "10.10.10.15"

OBSERVATION_SECONDS = 30


def service_active():

    result = subprocess.run(
        [
            "systemctl",
            "is-active",
            "--quiet",
            "edge-gateway-zeek.service"
        ],
        timeout=10
    )

    return result.returncode == 0


def increasing(values):

    return (
        len(values) >= 2
        and values[-1] > values[0]
        and all(
            b >= a
            for a, b in zip(values, values[1:])
        )
    )


def main():

    print("=" * 75)
    print("EDGE AI SECURE IoT GATEWAY")
    print("Live Flow Counter Validation")
    print("=" * 75)

    if not service_active():

        print("[FAIL] Zeek service is not active")

        return 1

    print("[PASS] Zeek service active")

    started = time.time()

    print(
        f"Collecting fresh telemetry for "
        f"{OBSERVATION_SECONDS} seconds...",
        flush=True
    )

    time.sleep(OBSERVATION_SECONDS)

    if not LOG_FILE.exists():

        print("[FAIL] Periodic telemetry log missing")

        return 1

    flows = defaultdict(list)

    malformed = 0

    with LOG_FILE.open() as source:

        for line in source:

            if not line.endswith("\n"):
                continue

            try:

                record = json.loads(line)

            except json.JSONDecodeError:

                malformed += 1
                continue

            if record.get("ts", 0) < started:
                continue

            if (
                record.get("id.orig_h") == CAMERA_IP
                and record.get("id.resp_h") == SERVER_IP
                and record.get("proto") == "udp"
                and record.get("uid")
            ):

                required = (
                    "orig_pkts",
                    "orig_ip_bytes",
                    "duration"
                )

                if not all(
                    isinstance(
                        record.get(key),
                        (int, float)
                    )
                    for key in required
                ):

                    malformed += 1
                    continue

                flows[record["uid"]].append(record)

    candidates = [
        (uid, records)
        for uid, records in flows.items()
        if len(records) >= 2
    ]

    if not candidates:

        print(
            "[FAIL] Insufficient fresh observations "
            "for a persistent camera flow"
        )

        return 1

    uid, records = max(
        candidates,
        key=lambda item: len(item[1])
    )

    records.sort(
        key=lambda record: record["ts"]
    )

    print(f"\nFlow UID: {uid}")
    print(f"Fresh observations: {len(records)}")

    print(
        f"\n{'Timestamp':<22}"
        f"{'Packets':<12}"
        f"{'IP Bytes':<15}"
        f"{'Duration':<12}"
    )

    for record in records:

        print(
            f"{record['ts']:<22.6f}"
            f"{record['orig_pkts']:<12}"
            f"{record['orig_ip_bytes']:<15}"
            f"{record['duration']:<12.3f}"
        )

    packets = [
        record["orig_pkts"]
        for record in records
    ]

    byte_counts = [
        record["orig_ip_bytes"]
        for record in records
    ]

    durations = [
        record["duration"]
        for record in records
    ]

    checks = {

        "Packet counters increasing":
            increasing(packets),

        "Byte counters increasing":
            increasing(byte_counts),

        "Connection duration increasing":
            increasing(durations),

        "Positive traffic volume":
            packets[-1] > 0
            and byte_counts[-1] > 0
    }

    print("\n===== VALIDATION RESULTS =====")

    for name, result in checks.items():

        status = "PASS" if result else "FAIL"

        print(f"[{status}] {name}")

    packet_delta = packets[-1] - packets[0]

    byte_delta = byte_counts[-1] - byte_counts[0]

    elapsed = records[-1]["ts"] - records[0]["ts"]

    print("\n===== OBSERVED TRAFFIC =====")

    print(f"Packet delta: {packet_delta}")
    print(f"IP byte delta: {byte_delta}")
    print(f"Elapsed time: {elapsed:.2f} seconds")

    if elapsed > 0:

        print(
            f"Packets/sec: "
            f"{packet_delta / elapsed:.2f}"
        )

        print(
            f"IP bytes/sec: "
            f"{byte_delta / elapsed:.2f}"
        )

    print(f"Malformed records skipped: {malformed}")

    print("=" * 75)

    print(
        f"Flow accounting checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    return 0 if all(checks.values()) else 1


if __name__ == "__main__":

    raise SystemExit(main())
