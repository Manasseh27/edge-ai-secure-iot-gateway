import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from gateway.identity.registry import (
    DEFAULT_IDENTITY_DATABASE,
    private_connection
)

from gateway.trust.analytics import (
    decode_assessment,
    latest_assessment
)

from gateway.trust.cli import (
    configured_inventory,
    load_configuration,
    read_identity_report
)

from gateway.trust.engine import (
    parse_timestamp,
    valid_number
)

from gateway.trust.runtime import (
    read_active_services
)


ROOT = Path(__file__).resolve().parents[2]

TRUST_UNIT = "edge-gateway-trust.service"


class ExperimentError(RuntimeError):

    pass


def utc_now():

    return datetime.now(timezone.utc)


def read_service_generation():

    services = read_active_services()

    process = subprocess.run(
        [
            "systemctl",
            "--user",
            "show",
            TRUST_UNIT,
            "--property=ActiveState",
            "--property=InvocationID"
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=5
    )

    properties = dict(
        line.split("=", 1)

        for line in process.stdout.splitlines()

        if "=" in line
    )

    invocation = properties.get(
        "InvocationID"
    )

    if (
        properties.get("ActiveState") != "active"

        or not invocation

        or invocation == "0" * 32
    ):

        raise ExperimentError(
            "Continuous trust service is unavailable"
        )

    services["trust"] = invocation

    return services


def require_stable_services(expected):

    if read_service_generation() != expected:

        raise ExperimentError(
            "Service generation changed during experiment"
        )


def read_authentication_times(inventory):

    report = read_identity_report(
        inventory
    )

    result = {}

    for identity in report["credentials"]:

        device = identity["device_id"]

        timestamp = identity["last_verified_at"]

        if (
            identity["identity_state"] != "enrolled"

            or identity["credential_state"] != "active"

            or type(timestamp) is not int

            or timestamp <= 0
        ):

            raise ExperimentError(
                f"Credential unavailable: {device}"
            )

        result[device] = timestamp

    if set(result) != set(inventory):

        raise ExperimentError(
            "Incomplete authenticated device inventory"
        )

    return result


def run_python(arguments):

    process = subprocess.run(
        [
            sys.executable,
            "-m",
            *arguments
        ],
        cwd=ROOT,
        capture_output=True,
        check=True,
        timeout=20
    )

    return process.stdout


def authenticate_devices(inventory):

    print(
        "\n===== FRESH DEVICE AUTHENTICATION =====",
        flush=True
    )

    with tempfile.TemporaryDirectory(
        prefix="trust-experiment-",
        dir=DEFAULT_IDENTITY_DATABASE.parent
    ) as directory:

        root = Path(directory)

        for device_id in sorted(inventory):

            challenge = root / f"{device_id}.json"

            signature = root / f"{device_id}.sig"

            challenge.write_bytes(
                run_python([
                    "gateway.identity.credential_cli",
                    "issue",
                    device_id,
                    "--purpose",
                    "authentication"
                ])
            )

            signature.write_bytes(
                run_python([
                    "gateway.identity.device_keys",
                    "sign",
                    device_id,
                    "--challenge",
                    str(challenge)
                ])
            )

            response = json.loads(
                run_python([
                    "gateway.identity.credential_cli",
                    "verify",
                    "--challenge",
                    str(challenge),
                    "--signature",
                    str(signature)
                ])
            )

            if (
                response.get("verified") is not True

                or response.get("device_id") != device_id

                or response.get("purpose") != "authentication"

                or response.get(
                    "network_authorization_granted"
                ) is not False
            ):

                raise ExperimentError(
                    f"Authentication failed: {device_id}"
                )

            print(
                f"[PASS] {device_id} authenticated",
                flush=True
            )

    return read_authentication_times(
        inventory
    )


def read_latest_assessments(device_ids):

    results = {}

    with closing(
        private_connection(
            DEFAULT_IDENTITY_DATABASE,
            readonly=True
        )
    ) as connection:

        connection.execute(
            "PRAGMA query_only = ON"
        )

        connection.execute("BEGIN")

        try:

            for device_id in device_ids:

                row = latest_assessment(
                    connection,
                    device_id
                )

                if row is not None:

                    results[device_id] = {
                        "assessment_id": row[
                            "assessment_id"
                        ],

                        "assessment": decode_assessment(
                            row
                        )
                    }

        finally:

            connection.rollback()

    return results


def matches_stage(
    record,
    verified_at,
    stage,
    maximum_authentication_age,
    maximum_assessment_age,
    not_before,
    now
):

    assessment = record["assessment"]

    evaluated = parse_timestamp(
        assessment["evaluated_at"]
    )

    if evaluated < not_before:

        return False

    record_age = (
        now - evaluated
    ).total_seconds()

    if not 0 <= record_age <= maximum_assessment_age:

        return False

    if (
        assessment.get(
            "network_authorization_granted"
        ) is not False

        or assessment.get(
            "automatic_quarantine"
        ) is not False

        or assessment.get(
            "evidence_provenance", {}
        ).get(
            "context_consistent"
        ) is not True
    ):

        return False

    authentication_age = assessment.get(
        "authentication_age_seconds"
    )

    if (
        not valid_number(authentication_age)

        or authentication_age < 0
    ):

        return False

    observed_timestamp = (
        evaluated.timestamp()
        - authentication_age
    )

    if abs(
        observed_timestamp - verified_at
    ) > 0.001:

        return False

    if stage == "eligible":

        return (
            assessment["decision"] == "eligible"

            and assessment["assessment_status"] == "assessed"

            and assessment[
                "authorization_eligible"
            ] is True

            and authentication_age + record_age
                <= maximum_authentication_age
        )

    if stage == "expired":

        return (
            assessment["decision"] == "denied"

            and assessment[
                "authorization_eligible"
            ] is False

            and authentication_age > maximum_authentication_age

            and "AUTHENTICATION_STALE_OR_INVALID"
                in assessment["reasons"]
        )

    raise ValueError(
        "Unknown experiment stage"
    )


def stage_observation(
    record,
    verified_at,
    stage,
    maximum_authentication_age
):

    assessment = record["assessment"]

    evaluated = parse_timestamp(
        assessment["evaluated_at"]
    )

    reference = verified_at

    if stage == "expired":

        reference += maximum_authentication_age

    return {
        "device_id": assessment["device_id"],

        "assessment_id": record["assessment_id"],

        "evaluated_at": assessment["evaluated_at"],

        "decision": assessment["decision"],

        "authentication_age_seconds": assessment[
            "authentication_age_seconds"
        ],

        "risk_score": assessment["risk_score"],

        "latency_seconds": round(
            evaluated.timestamp() - reference,
            6
        ),

        "reasons": assessment["reasons"]
    }


def await_stage(
    name,
    stage,
    inventory,
    authentication_times,
    generation,
    configuration,
    not_before,
    timeout
):

    print(
        f"\n===== {name.upper()} =====",
        flush=True
    )

    authentication_limit = configuration[
        "freshness"
    ]["maximum_authentication_age_seconds"]

    assessment_limit = configuration[
        "worker"
    ]["maximum_assessment_age_seconds"]

    deadline = time.monotonic() + timeout

    last_observed = {}

    while time.monotonic() < deadline:

        require_stable_services(
            generation
        )

        records = read_latest_assessments(
            sorted(inventory)
        )

        now = utc_now()

        matched = {}

        last_observed = {}

        for device_id, record in records.items():

            assessment = record[
                "assessment"
            ]

            last_observed[device_id] = {
                "decision": assessment["decision"],
                "reasons": assessment["reasons"]
            }

            if matches_stage(
                record,
                authentication_times[device_id],
                stage,
                authentication_limit,
                assessment_limit,
                not_before,
                now
            ):

                matched[device_id] = stage_observation(
                    record,
                    authentication_times[device_id],
                    stage,
                    authentication_limit
                )

        if set(matched) == set(inventory):

            require_stable_services(
                generation
            )

            if read_authentication_times(
                inventory
            ) != authentication_times:

                raise ExperimentError(
                    "Authentication changed during observation"
                )

            for device_id, observation in matched.items():

                print(
                    f"[PASS] {device_id}: "
                    f"{observation['decision'].upper()} "
                    f"latency={observation['latency_seconds']:.3f}s",

                    flush=True
                )

            return {
                "stage": name,
                "expected": stage,
                "passed": True,
                "observations": matched
            }

        print(
            f"Waiting for {stage}: "
            f"{len(matched)}/{len(inventory)} devices",

            flush=True
        )

        time.sleep(2)

    raise ExperimentError(
        f"Stage timed out: {name}. "
        f"Latest genuine observations: "
        f"{json.dumps(last_observed)}"
    )


def check_expired_eligibility(
    authentication_times,
    authentication_limit,
    end
):

    violations = []

    end_us = int(
        end.timestamp() * 1_000_000
    )

    with closing(
        private_connection(
            DEFAULT_IDENTITY_DATABASE,
            readonly=True
        )
    ) as connection:

        connection.execute("BEGIN")

        try:

            for device_id, verified_at in (
                authentication_times.items()
            ):

                deadline_us = int(
                    (
                        verified_at
                        + authentication_limit
                    ) * 1_000_000
                )

                rows = connection.execute("""
                    SELECT assessment_id,
                           evaluated_at,
                           decision

                    FROM trust_assessments

                    WHERE device_id = ?

                      AND evaluated_at_us > ?

                      AND evaluated_at_us <= ?

                      AND decision IN (
                          'eligible',
                          'restricted'
                      )
                """, (
                    device_id,
                    deadline_us,
                    end_us
                )).fetchall()

                violations.extend(
                    dict(row)
                    for row in rows
                )

        finally:

            connection.rollback()

    return violations


def main():

    if os.geteuid() == 0:

        print(
            "[ERROR] Run as the normal identity owner"
        )

        return 1

    os.umask(0o077)

    experiment_id = str(uuid.uuid4())

    configuration = load_configuration(
        "trust.yaml",
        "trust"
    )

    inventory = configured_inventory()

    authentication_limit = configuration[
        "freshness"
    ]["maximum_authentication_age_seconds"]

    report = {
        "experiment_id": experiment_id,

        "evaluation_type": (
            "controlled_live_trust_lifecycle"
        ),

        "started_at": utc_now().isoformat(),

        "authentication_validity_seconds": (
            authentication_limit
        ),

        "device_count": len(inventory),

        "automatic_quarantine": False,

        "network_authorization_granted": False,

        "stages": [],

        "passed": False
    }

    try:

        generation = read_service_generation()

        report["service_generation"] = (
            generation
        )

        existing_authentication = (
            read_authentication_times(inventory)
        )

        report["stages"].append(
            await_stage(
                "initial_expired_authentication",
                "expired",
                inventory,
                existing_authentication,
                generation,
                configuration,
                utc_now(),
                authentication_limit + 45
            )
        )

        first_started = utc_now()

        first_authentication = authenticate_devices(
            inventory
        )

        require_stable_services(generation)

        report["stages"].append(
            await_stage(
                "fresh_authentication",
                "eligible",
                inventory,
                first_authentication,
                generation,
                configuration,
                first_started,
                45
            )
        )

        print(
            "\nWaiting for natural authentication expiry. "
            "Do not authenticate devices independently.",
            flush=True
        )

        report["stages"].append(
            await_stage(
                "natural_authentication_expiration",
                "expired",
                inventory,
                first_authentication,
                generation,
                configuration,
                first_started,
                authentication_limit + 45
            )
        )

        violations = check_expired_eligibility(
            first_authentication,
            authentication_limit,
            utc_now()
        )

        report["expired_eligibility_violations"] = (
            violations
        )

        if violations:

            raise ExperimentError(
                "Eligible or restricted assessment "
                "observed after authentication expiry"
            )

        second_started = utc_now()

        second_authentication = authenticate_devices(
            inventory
        )

        report["stages"].append(
            await_stage(
                "authentication_recovery",
                "eligible",
                inventory,
                second_authentication,
                generation,
                configuration,
                second_started,
                45
            )
        )

        report["passed"] = True

    except (
        ExperimentError,
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        sqlite3.Error,
        subprocess.SubprocessError
    ) as error:

        report["error"] = str(error)

        print(
            f"\n[FAIL] {error}",
            flush=True
        )

    finally:

        report["completed_at"] = (
            utc_now().isoformat()
        )

        output = (
            ROOT
            / "runtime"
            / f"trust_lifecycle_{experiment_id}.json"
        )

        output.write_text(
            json.dumps(
                report,
                indent=2,
                allow_nan=False
            ) + "\n"
        )

        print("\n===== LIFECYCLE EVALUATION =====")

        print("Experiment ID:", experiment_id)

        print(
            "Completed stages:",
            len(report["stages"]),
            "/ 4"
        )

        print("Passed:", report["passed"])

        print("Automatic quarantine: DISABLED")

        print("Network authorization: DISABLED")

        print("Report:", output)

    return 0 if report["passed"] else 1


if __name__ == "__main__":

    raise SystemExit(main())
