#!/usr/bin/env python3

import argparse
import json
import logging
import os
import random
import socket
import time
import urllib.request

from datetime import datetime, timezone
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]

with open(ROOT / "config/behavior.yaml") as file:
    CONFIG = yaml.safe_load(file)

SERVER_IP = CONFIG["server"]["ip"]
HTTP_PORT = CONFIG["server"]["http_port"]
UDP_PORT = CONFIG["server"]["udp_port"]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(message)s"
)


def timestamp():

    return datetime.now(timezone.utc).isoformat()


def sleep_with_jitter(profile):

    interval = profile["interval"]
    jitter = profile["jitter"]

    delay = interval + random.uniform(-jitter, jitter)

    time.sleep(max(0.1, delay))


def send_telemetry(device, payload):

    url = (
        f"http://{SERVER_IP}:{HTTP_PORT}"
        f"/telemetry/{device}"
    )

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )

    try:

        with opener.open(request, timeout=3) as response:
            return response.status == 200

    except OSError as error:

        logging.getLogger(device).warning(
            "Transmission failed: %s", error
        )

        return False


def camera():

    profile = CONFIG["camera"]
    logger = logging.getLogger("camera")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:

        while True:

            sent = 0

            for _ in range(profile["packets_per_interval"]):

                size = random.randint(
                    profile["payload_min"],
                    profile["payload_max"]
                )

                payload = os.urandom(size)

                sent += sock.sendto(
                    payload,
                    (SERVER_IP, UDP_PORT)
                )

                time.sleep(0.02)

            logger.info("Video-like payload sent: %s bytes", sent)

            sleep_with_jitter(profile)


def hvac():

    profile = CONFIG["hvac"]
    logger = logging.getLogger("hvac")

    temperature = 24.0
    humidity = 52.0

    while True:

        temperature = max(
            profile["temperature_min"],
            min(
                profile["temperature_max"],
                temperature + random.uniform(-0.3, 0.3)
            )
        )

        humidity = max(
            profile["humidity_min"],
            min(
                profile["humidity_max"],
                humidity + random.uniform(-1.0, 1.0)
            )
        )

        payload = {
            "device_id": "IOT-002",
            "timestamp": timestamp(),
            "temperature": round(temperature, 2),
            "humidity": round(humidity, 2),
            "status": "operational"
        }

        success = send_telemetry("hvac", payload)

        logger.info(
            "Temperature=%s Humidity=%s Delivered=%s",
            payload["temperature"],
            payload["humidity"],
            success
        )

        sleep_with_jitter(profile)


def smart_lock():

    profile = CONFIG["lock"]
    logger = logging.getLogger("lock")

    while True:

        state = (
            "unlocked"
            if random.random() < profile["unlock_probability"]
            else "locked"
        )

        payload = {
            "device_id": "IOT-003",
            "timestamp": timestamp(),
            "state": state,
            "battery": random.randint(85, 100),
            "event": "status_update"
        }

        success = send_telemetry("lock", payload)

        logger.info(
            "State=%s Delivered=%s",
            state,
            success
        )

        sleep_with_jitter(profile)


def printer():

    profile = CONFIG["printer"]
    logger = logging.getLogger("printer")

    pages_printed = 0
    toner = 100

    while True:

        active_job = (
            random.random() < profile["job_probability"]
        )

        if active_job:

            pages_printed += random.randint(1, 5)
            toner = max(0, toner - 1)

        payload = {
            "device_id": "IOT-004",
            "timestamp": timestamp(),
            "status": "printing" if active_job else "idle",
            "pages_printed": pages_printed,
            "toner_level": toner
        }

        success = send_telemetry("printer", payload)

        logger.info(
            "Status=%s Pages=%s Delivered=%s",
            payload["status"],
            pages_printed,
            success
        )

        sleep_with_jitter(profile)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "device",
        choices=["camera", "hvac", "lock", "printer"]
    )

    args = parser.parse_args()

    handlers = {
        "camera": camera,
        "hvac": hvac,
        "lock": smart_lock,
        "printer": printer
    }

    logging.getLogger(args.device).info(
        "Virtual IoT device started"
    )

    try:
        handlers[args.device]()
    except KeyboardInterrupt:
        logging.getLogger(args.device).info(
            "Device stopped"
        )


if __name__ == "__main__":
    main()
