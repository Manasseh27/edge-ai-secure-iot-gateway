import json
import subprocess

from collections import Counter, deque
from pathlib import Path

from gateway.telemetry.normalizer import (
    TelemetryNormalizer
)


ROOT = Path(__file__).resolve().parents[2]

SOURCES = [
    ("zeek", "conn", "logs/zeek/conn.log"),
    ("zeek", "iot_flow_stats",
     "logs/zeek/iot_flow_stats.log"),
    ("zeek", "http", "logs/zeek/http.log"),
    ("zeek", "dns", "logs/zeek/dns.log"),
    ("zeek", "ssl", "logs/zeek/ssl.log"),
    ("suricata", "eve", "logs/suricata/eve.json")
]

REQUIRED = {
    "conn", "iot_flow_stats", "http", "eve"
}


def capture_session(sensor):

    unit = f"edge-gateway-{sensor}.service"

    result = subprocess.run(
        [
            "systemctl", "show", unit,
            "--property=InvocationID",
            "--value"
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10
    )

    session = result.stdout.strip()

    if not session or set(session) == {"0"}:
        raise RuntimeError(
            f"No active capture session for {sensor}"
        )

    return session


def main():

    normalizer = TelemetryNormalizer()

    sessions = {
        sensor: capture_session(sensor)
        for sensor in ("zeek", "suricata")
    }

    counts = Counter()
    observed_devices = set()

    total = 0
    failures = 0

    print("=" * 65)
    print("EDGE AI SECURE IoT GATEWAY")
    print("Real Telemetry Normalization Test")
    print("=" * 65)

    for sensor, stream, relative_path in SOURCES:

        path = ROOT / relative_path

        if not path.exists():

            if stream in REQUIRED:
                print(f"[FAIL] Missing {relative_path}")
                failures += 1
            else:
                print(f"[SKIP] Optional {relative_path}")

            continue

        with path.open() as source:
            lines = deque(source, maxlen=100)

        successful = 0

        for line in lines:

            if not line.strip():
                continue

            if not line.endswith("\n"):
                continue

            try:
                record = json.loads(line)

                event = normalizer.normalize(
                    sensor,
                    stream,
                    sessions[sensor],
                    record
                )

                event.to_json()

                counts[
                    f"{sensor}:{event.event_type}"
                ] += 1

                for endpoint in (
                    event.source,
                    event.destination
                ):
                    if endpoint.device_id:
                        observed_devices.add(
                            endpoint.device_id
                        )

                successful += 1
                total += 1

            except Exception as error:

                failures += 1

                print(
                    f"[ERROR] {sensor}/{stream}: "
                    f"{error}"
                )

        if stream in REQUIRED and successful == 0:
            failures += 1

        print(
            f"[RESULT] {sensor}/{stream}: "
            f"{successful} normalized"
        )

    print("\n===== EVENT DISTRIBUTION =====")

    for event_type, count in sorted(counts.items()):
        print(f"{event_type:<30} {count}")

    print("\n===== DEVICE ATTRIBUTION =====")

    for device_id in sorted(observed_devices):
        print(f"[VISIBLE] {device_id}")

    expected = {
        device["id"]
        for device in normalizer.registry.all_devices()
    }

    if observed_devices != expected:
        failures += 1

    print("=" * 65)
    print(f"Normalized records: {total}")
    print(
        f"Attributed devices: "
        f"{len(observed_devices)}/{len(expected)}"
    )
    print(f"Failures: {failures}")
    print("=" * 65)

    return 0 if total > 0 and failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
