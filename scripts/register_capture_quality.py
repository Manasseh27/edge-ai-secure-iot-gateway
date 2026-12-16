import argparse
import subprocess

from gateway.telemetry.storage import TelemetryStore
from gateway.telemetry.quality import DataQualityRegistry


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--sensor",
        choices=("zeek", "suricata"),
        required=True
    )

    parser.add_argument(
        "--status",
        choices=(
            "validated",
            "rejected",
            "unverified"
        ),
        required=True
    )

    parser.add_argument(
        "--reason",
        required=True
    )

    args = parser.parse_args()

    unit = f"edge-gateway-{args.sensor}.service"

    subprocess.run(
        ["systemctl", "is-active", "--quiet", unit],
        check=True,
        timeout=10
    )

    session = subprocess.run(
        [
            "systemctl",
            "show",
            unit,
            "--property=InvocationID",
            "--value"
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10
    ).stdout.strip()

    if not session or set(session) == {"0"}:

        raise RuntimeError(
            "No active capture session"
        )

    store = TelemetryStore()

    try:

        registry = DataQualityRegistry(
            store.connection
        )

        registry.register(
            args.sensor,
            session,
            args.status,
            args.reason
        )

        print("=" * 65)
        print("CAPTURE DATA QUALITY REGISTRY")
        print("=" * 65)
        print(f"Sensor: {args.sensor}")
        print(f"Session: {session}")
        print(f"Status: {args.status}")
        print(f"Reason: {args.reason}")
        print("=" * 65)

    finally:

        store.close()


if __name__ == "__main__":

    main()
