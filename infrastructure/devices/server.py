#!/usr/bin/env python3

import json
import logging
import socket
import threading

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    format="%(asctime)s [SERVER] %(message)s"
)

logger = logging.getLogger("iot-server")


class TelemetryHandler(BaseHTTPRequestHandler):

    def send_json(self, status, payload):

        response = json.dumps(payload).encode()

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()

        self.wfile.write(response)

    def do_GET(self):

        if self.path == "/health":
            self.send_json(200, {
                "status": "online",
                "service": "iot-collector",
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat()
            })
        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self):

        allowed_paths = {
            "/telemetry/hvac",
            "/telemetry/lock",
            "/telemetry/printer"
        }

        if self.path not in allowed_paths:
            self.send_json(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", 0))

            if length <= 0 or length > 65536:
                self.send_json(400, {"error": "Invalid size"})
                return

            data = json.loads(self.rfile.read(length))

            if not isinstance(data, dict):
                raise ValueError("Expected JSON object")

            logger.info(
                "HTTP source=%s path=%s data=%s",
                self.client_address[0],
                self.path,
                data
            )

            self.send_json(200, {
                "status": "received"
            })

        except (ValueError, UnicodeError):
            self.send_json(400, {"error": "Invalid telemetry"})

    def log_message(self, format, *args):
        return


def udp_listener():

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:

        sock.bind((SERVER_IP, UDP_PORT))

        logger.info("UDP listener ready on %s:%s", SERVER_IP, UDP_PORT)

        packets = 0
        total_bytes = 0

        while True:

            payload, address = sock.recvfrom(65535)

            packets += 1
            total_bytes += len(payload)

            if packets % 40 == 0:

                logger.info(
                    "UDP source=%s packets=%s total_bytes=%s",
                    address[0],
                    packets,
                    total_bytes
                )


def main():

    thread = threading.Thread(
        target=udp_listener,
        daemon=True
    )

    thread.start()

    server = ThreadingHTTPServer(
        (SERVER_IP, HTTP_PORT),
        TelemetryHandler
    )

    logger.info(
        "HTTP listener ready on %s:%s",
        SERVER_IP,
        HTTP_PORT
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
