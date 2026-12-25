import argparse
import json
import os
import sqlite3
import sys

from contextlib import closing, redirect_stdout
from ipaddress import ip_address
from pathlib import Path

import yaml

from gateway.features.window_engine import (
    capture_session
)

from gateway.identity.registry import (
    DEFAULT_IDENTITY_DATABASE,
    private_connection
)

from gateway.identity.credential_cli import (
    credential_status
)

from gateway.telemetry.storage import (
    DEFAULT_DATABASE
)

from gateway.trust.engine import TrustEngine

from gateway.trust.storage import TrustStorage

from gateway.trust.processor import TrustProcessor

from gateway.trust.evidence import (
    EvidenceError,
    SecurityEvidenceAdapter,
    connect_telemetry_readonly
)

from gateway.trust.runtime import (
    RuntimeBindingReader
)


ROOT = Path(__file__).resolve().parents[2]


def load_configuration(filename, section):

    return yaml.safe_load(
        (ROOT / "config" / filename).read_text()
    )[section]


def configured_inventory():

    configuration = yaml.safe_load(
        (ROOT / "config/devices.yaml").read_text()
    )

    devices = {}

    for device in configuration["devices"]:

        identifier = device["id"]

        if (
            not isinstance(identifier, str)
            or not identifier
            or identifier in devices
        ):

            raise ValueError(
                "Invalid device inventory"
            )

        devices[identifier] = {
            "device_id": identifier,

            "device_name": device["name"],

            "device_type": device["type"],

            "ip_address": str(
                ip_address(device["ip"])
            )
        }

    return devices


def read_identity_report(expected_inventory):

    if configured_inventory() != expected_inventory:

        raise EvidenceError(
            "Configured inventory changed"
        )

    with closing(
        private_connection(
            DEFAULT_IDENTITY_DATABASE,
            readonly=True
        )
    ) as connection:

        connection.execute("BEGIN")

        try:

            rows = connection.execute("""
                SELECT
                    device_id,
                    device_name,
                    device_type,
                    ip_address

                FROM device_identities
            """).fetchall()

            registered = {
                row["device_id"]: dict(row)
                for row in rows
            }

            if registered != expected_inventory:

                raise EvidenceError(
                    "Registered identity inventory mismatch"
                )

            return credential_status(connection)

        finally:

            connection.rollback()


def verify_model_artifacts(configuration):

    from intelligence.inference.model_loader import (
        ModelRegistry
    )

    directory = (
        ROOT
        / configuration["storage"]["directory"]
    )

    registry = ModelRegistry(
        version=configuration["model_version"],

        artifact_directory=directory
    )

    with redirect_stdout(sys.stderr):

        registry.verify_ensemble_artifacts()

    if registry.manifest_hash is None:

        raise EvidenceError(
            "Model integrity verification failed"
        )

    return registry.manifest_hash


def collect_security_evidence(device_ids, binding):

    if (
        capture_session("zeek")
        != binding.capture_session

        or capture_session("suricata")
        != binding.suricata_session
    ):

        raise EvidenceError(
            "Capture identity changed before evidence collection"
        )

    with closing(
        connect_telemetry_readonly(
            DEFAULT_DATABASE
        )
    ) as connection:

        adapter = SecurityEvidenceAdapter(
            connection
        )

        results = adapter.collect(
            device_ids,
            binding
        )

    if (
        capture_session("zeek")
        != binding.capture_session

        or capture_session("suricata")
        != binding.suricata_session
    ):

        raise EvidenceError(
            "Capture identity changed after evidence collection"
        )

    return results


def evaluate_live():

    if os.geteuid() == 0:

        raise RuntimeError(
            "Run trust assessments as the normal identity owner"
        )

    inventory = configured_inventory()

    trust_config = load_configuration(
        "trust.yaml", "trust"
    )

    risk_config = load_configuration(
        "risk.yaml", "risk"
    )

    intelligence_config = load_configuration(
        "intelligence.yaml", "intelligence"
    )

    cdcac_config = load_configuration(
        "cdcac.yaml", "cdcac"
    )

    binding_reader = RuntimeBindingReader(

        model_version=intelligence_config[
            "model_version"
        ],

        risk_policy_version=risk_config[
            "policy_version"
        ],

        algorithm_version=cdcac_config[
            "algorithm_version"
        ],

        model_verifier=lambda: (
            verify_model_artifacts(
                intelligence_config
            )
        )
    )

    engine = TrustEngine(trust_config)

    with closing(
        private_connection(
            DEFAULT_IDENTITY_DATABASE,
            readonly=False
        )
    ) as connection:

        storage = TrustStorage(connection)

        processor = TrustProcessor(

            engine=engine,

            storage=storage,

            device_ids=sorted(inventory),

            identity_reader=lambda: (
                read_identity_report(inventory)
            ),

            binding_reader=binding_reader,

            evidence_reader=collect_security_evidence
        )

        return processor.run_cycle()


def main():

    parser = argparse.ArgumentParser(
        description="Live advisory zero-trust evaluation"
    )

    parser.add_argument(
        "--require-live",
        action="store_true",
        help=(
            "Return failure if live assessments "
            "are unavailable"
        )
    )

    args = parser.parse_args()

    try:

        report = evaluate_live()

    except (
        OSError,
        sqlite3.Error,
        ValueError,
        RuntimeError,
        KeyError
    ) as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr
        )

        return 1

    print(
        json.dumps(
            report,
            indent=2,
            allow_nan=False
        )
    )

    if args.require_live:

        complete = (
            not report["source_errors"]

            and report["devices_assessed"] > 0

            and all(
                item["assessment_status"] == "assessed"
                and item["evidence_provenance"][
                    "context_consistent"
                ]

                for item in report["assessments"]
            )
        )

        return 0 if complete else 1

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
