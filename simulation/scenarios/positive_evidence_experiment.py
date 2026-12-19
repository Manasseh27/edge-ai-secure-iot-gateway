import json
import socket
import subprocess
import sys
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path

from gateway.features.window_engine import (
    capture_session,
    utc_string
)


ROOT = Path(__file__).resolve().parents[2]

SOURCE_NAMESPACE = "iot-camera"
SOURCE_DEVICE = "IOT-001"
DESTINATION_DEVICE = "IOT-005"

DESTINATION_IP = "10.10.10.15"
DESTINATION_PORT = 445

EXPECTED_SIGNATURE = 1000002
REQUEST_COUNT = 3


def now():

    return utc_string(
        datetime.now(timezone.utc)
    )


def controlled_connection():

    started_at = now()

    client_code = """
import json
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

    sock.settimeout(2)

    sock.bind(("10.10.10.11", 0))

    source_port = sock.getsockname()[1]

    result = sock.connect_ex(("10.10.10.15", 445))

    print(json.dumps({
        "source_port": source_port,
        "connection_result": result
    }))
"""

    result = subprocess.run(
        [
            "ip",
            "netns",
            "exec",
            SOURCE_NAMESPACE,
            sys.executable,
            "-c",
            client_code
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=True
    )

    observation = json.loads(result.stdout)

    observation["started_at"] = started_at

    observation["completed_at"] = now()

    return observation


def main():

    zeek_session = capture_session("zeek")

    suricata_session = capture_session("suricata")

    if not zeek_session or not suricata_session:

        raise RuntimeError(
            "Monitoring sensors must be active"
        )

    experiment = {
        "experiment_id": str(uuid.uuid4()),

        "experiment_type":
            "controlled_tcp_positive_evidence",

        "started_at": now(),

        "zeek_session": zeek_session,

        "suricata_session": suricata_session,

        "source_device": SOURCE_DEVICE,

        "destination_device": DESTINATION_DEVICE,

        "destination_port": DESTINATION_PORT,

        "expected_signature": EXPECTED_SIGNATURE,

        "expected_cdcac_qualification": True,

        "automatic_quarantine": False,

        "requests": []
    }

    print("=" * 72)
    print("CONTROLLED POSITIVE EVIDENCE EXPERIMENT")
    print("=" * 72)

    for _ in range(REQUEST_COUNT):

        observation = controlled_connection()

        experiment["requests"].append(observation)

        print(
            "[CONNECTION]",
            "source_port=", observation["source_port"],
            "result=", observation["connection_result"]
        )

        time.sleep(2)

    experiment["completed_at"] = now()

    if (
        capture_session("zeek") != zeek_session
        or capture_session("suricata") != suricata_session
    ):

        raise RuntimeError(
            "Capture session changed during experiment"
        )

    output = (
        ROOT
        / "runtime"
        / "positive_evidence_experiment.json"
    )

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output.write_text(
        json.dumps(experiment, indent=2) + "\n"
    )

    print("\nExperiment ID:", experiment["experiment_id"])

    print("Connections:", len(experiment["requests"]))

    print("Expected signature:", EXPECTED_SIGNATURE)

    print("Manifest:", output)

    print("Automatic quarantine: DISABLED")


if __name__ == "__main__":

    main()
