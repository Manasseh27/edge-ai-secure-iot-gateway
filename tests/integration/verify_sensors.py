import json
import sys

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

ZEEK = ROOT / "logs/zeek"
SURICATA = ROOT / "logs/suricata"

DEVICES = {
    "10.10.10.11": "Camera",
    "10.10.10.12": "HVAC",
    "10.10.10.13": "Smart Lock",
    "10.10.10.14": "Printer",
    "10.10.10.15": "Server"
}


def read_json_lines(path):
    if not path.exists():
        return []

    records = []

    with path.open(errors="replace") as source:
        for line in source:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return records


def check(name, condition, details=""):
    status = "PASS" if condition else "FAIL"

    print(f"[{status}] {name}: {details}")

    return bool(condition)


def main():
    print("=" * 65)
    print("EDGE AI SECURE IoT GATEWAY")
    print("Network Intelligence Integration Test")
    print("=" * 65)

    results = []

    connections = read_json_lines(
        ZEEK / "conn.log"
    )

    flows = read_json_lines(
        ZEEK / "iot_flow_stats.log"
    )

    http = read_json_lines(
        ZEEK / "http.log"
    )

    eve = read_json_lines(
        SURICATA / "eve.json"
    )

    results.append(check(
        "Zeek connection metadata",
        len(connections) > 0,
        f"{len(connections)} records"
    ))

    results.append(check(
        "Zeek periodic flow telemetry",
        len(flows) > 0,
        f"{len(flows)} records"
    ))

    results.append(check(
        "Zeek HTTP metadata",
        len(http) > 0,
        f"{len(http)} records"
    ))

    results.append(check(
        "Suricata EVE telemetry",
        len(eve) > 0,
        f"{len(eve)} events"
    ))

    observed = set()

    for record in connections + flows + http:
        for field in ("id.orig_h", "id.resp_h"):
            address = record.get(field)

            if address in DEVICES:
                observed.add(address)

    results.append(check(
        "IoT device visibility",
        observed == set(DEVICES),
        f"{len(observed)}/{len(DEVICES)} devices"
    ))

    for address, name in DEVICES.items():
        status = "VISIBLE" if address in observed \
            else "NOT OBSERVED"

        print(f"    {name:<15} {address:<15} {status}")

    event_types = {}

    for event in eve:
        event_type = event.get(
            "event_type",
            "unknown"
        )

        event_types[event_type] = \
            event_types.get(event_type, 0) + 1

    print("\nSuricata event distribution:")

    for name, count in sorted(event_types.items()):
        print(f"    {name:<15} {count}")

    alerts = [
        event for event in eve
        if event.get("event_type") == "alert"
        and event.get("alert", {}).get(
            "signature_id"
        ) == 1000001
    ]

    results.append(check(
        "Controlled IDS detection",
        len(alerts) > 0,
        f"{len(alerts)} validation alerts"
    ))

    print("=" * 65)

    passed = sum(results)

    print(f"Integration checks: {passed}/{len(results)} passed")

    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
