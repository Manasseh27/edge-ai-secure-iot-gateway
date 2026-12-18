import argparse
import json
import subprocess
import time

from datetime import datetime, timezone
from pathlib import Path

from gateway.features.window_engine import (
    capture_session,
    utc_string
)


ROOT = Path(__file__).resolve().parents[2]

NAMESPACE = "iot-camera"

TARGET = (
    "http://10.10.10.15:8080"
    "/gateway-ids-test"
)

EXPECTED_SIGNATURE = 1000001


def execute_controlled_request():

    started_at = utc_string(
        datetime.now(timezone.utc)
    )

    result = subprocess.run(
        [
            "ip",
            "netns",
            "exec",
            NAMESPACE,
            "curl",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "--silent",
            "--show-error",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            TARGET
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False
    )

    completed_at = utc_string(
        datetime.now(timezone.utc)
    )

    if result.returncode != 0:

        raise RuntimeError(
            result.stderr.strip()
            or "Controlled request failed"
        )

    return {
        "started_at": started_at,
        "completed_at": completed_at,
        "http_status": result.stdout.strip(),
        "return_code": result.returncode
    }


def run_experiment():

    zeek_session = capture_session("zeek")

    suricata_session = capture_session("suricata")

    if not zeek_session or not suricata_session:

        raise RuntimeError(
            "Monitoring sensors must be active"
        )

    experiment = {
        "experiment_type":
            "controlled_http_negative_control",

        "started_at": utc_string(
            datetime.now(timezone.utc)
        ),

        "zeek_session": zeek_session,

        "suricata_session": suricata_session,

        "source_device": "IOT-001",

        "destination_device": "IOT-005",

        "expected_signature":
            EXPECTED_SIGNATURE,

        "expected_ids_alert": True,

        "expected_cdcac_qualification": False,

        "automatic_quarantine": False,

        "requests": []
    }

    for _ in range(3):

        request = execute_controlled_request()

        experiment["requests"].append(request)

        print(
            "[REQUEST]",
            request["completed_at"],
            "HTTP",
            request["http_status"]
        )

        time.sleep(2)

    if (
        capture_session("zeek") != zeek_session
        or capture_session("suricata") != suricata_session
    ):

        raise RuntimeError(
            "Capture session changed during experiment"
        )

    experiment["completed_at"] = utc_string(
        datetime.now(timezone.utc)
    )

    return experiment


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        type=Path,
        default=(
            ROOT
            / "runtime"
            / "controlled_evidence_experiment.json"
        )
    )

    args = parser.parse_args()

    print("=" * 72)
    print("EDGE AI SECURE IoT GATEWAY")
    print("CONTROLLED LIVE EVIDENCE EXPERIMENT")
    print("=" * 72)

    report = run_experiment()

    args.output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    args.output.write_text(
        json.dumps(report, indent=2) + "\n"
    )

    print("\nExperiment manifest:", args.output)

    print("Requests completed:", len(report["requests"]))

    print("Expected IDS signature:", EXPECTED_SIGNATURE)

    print("Expected CDCAC qualification: FALSE")

    print("Automatic quarantine: DISABLED")


if __name__ == "__main__":

    main()
