import argparse
import json
import math
import sqlite3
import sys

from collections import Counter
from collections.abc import Mapping
from contextlib import closing
from datetime import datetime, timezone

from gateway.identity.registry import (
    DEFAULT_IDENTITY_DATABASE,
    private_connection
)

from gateway.identity.credential_cli import credential_status

from gateway.trust.cli import (
    configured_inventory,
    load_configuration,
    verify_model_artifacts
)

from gateway.trust.engine import (
    parse_timestamp,
    timestamp_age,
    valid_number,
    fresh
)

from gateway.trust.runtime import RuntimeBindingReader

from gateway.trust.storage import (
    decision_fingerprint,
    timestamp_microseconds,
    validate_assessment
)


def decode_assessment(row):

    row = dict(row)

    assessment = validate_assessment(
        json.loads(row["payload"])
    )

    if decision_fingerprint(assessment) != row["assessment_id"]:

        raise ValueError(
            "Assessment fingerprint mismatch"
        )

    bindings = {
        "device_id": "device_id",
        "trust_policy_version": "policy_version",
        "evaluated_at": "evaluated_at",
        "decision": "decision",
        "assessment_status": "assessment_status"
    }

    for field, column in bindings.items():

        if assessment[field] != row[column]:

            raise ValueError(
                f"Assessment metadata mismatch: {field}"
            )

    if int(assessment["authorization_eligible"]) != (
        row["authorization_eligible"]
    ):

        raise ValueError(
            "Assessment eligibility mismatch"
        )

    if timestamp_microseconds(
        assessment["evaluated_at"]
    ) != row["evaluated_at_us"]:

        raise ValueError(
            "Assessment timestamp mismatch"
        )

    return assessment


def current_view(
    assessment,
    identity,
    configuration,
    binding,
    now
):

    result = {
        "current_decision": "unknown",

        "last_recorded_decision": None,

        "record_status": "unavailable",

        "assessment_age_seconds": None,

        "behavioral_trust_score": None,

        "risk_score": None,

        "advisory_eligible": False,

        "network_authorization_granted": False,

        "automatic_quarantine": False,

        "reasons": []
    }

    def unavailable(reason):

        result["reasons"].append(reason)

        return result

    if assessment is None:

        return unavailable(
            "NO_STORED_ASSESSMENT"
        )

    result["last_recorded_decision"] = (
        assessment["decision"]
    )

    age = timestamp_age(
        assessment["evaluated_at"],
        now
    )

    result["assessment_age_seconds"] = age

    maximum = configuration[
        "worker"
    ]["maximum_assessment_age_seconds"]

    if (
        not valid_number(maximum)
        or not 0 < maximum <= 30
    ):

        raise ValueError(
            "Invalid assessment freshness policy"
        )

    if not fresh(age, maximum):

        return unavailable(
            "ASSESSMENT_STALE_OR_INVALID"
        )

    if assessment["trust_policy_version"] != (
        configuration["policy_version"]
    ):

        return unavailable(
            "TRUST_POLICY_CHANGED"
        )

    if assessment["decision"] == "denied":

        result["current_decision"] = "denied"

        result["record_status"] = "fresh"

        result["reasons"] = list(
            assessment["reasons"]
        )

        return result

    if assessment["assessment_status"] != "assessed":

        return unavailable(
            "ASSESSMENT_NOT_QUALIFIED"
        )

    if not isinstance(identity, Mapping):

        return unavailable(
            "CURRENT_IDENTITY_UNAVAILABLE"
        )

    if identity.get("identity_state") != "enrolled":

        return unavailable(
            "CURRENT_IDENTITY_NOT_ENROLLED"
        )

    if identity.get("credential_state") != "active":

        return unavailable(
            "CURRENT_CREDENTIAL_NOT_ACTIVE"
        )

    if (
        identity.get("revision")
        != assessment.get("identity_revision")

        or identity.get("credential_fingerprint")
        != assessment.get("credential_fingerprint")
    ):

        return unavailable(
            "IDENTITY_CHANGED_SINCE_ASSESSMENT"
        )

    if binding is None:

        return unavailable(
            "CURRENT_SECURITY_BINDING_UNAVAILABLE"
        )

    provenance = assessment.get(
        "evidence_provenance"
    )

    if (
        not isinstance(provenance, Mapping)
        or provenance.get("context_consistent") is not True
    ):

        return unavailable(
            "ASSESSMENT_PROVENANCE_INVALID"
        )

    if (
        assessment.get("capture_session")
        != binding.capture_session

        or assessment.get("model_version")
        != binding.model_version

        or assessment.get("model_manifest_sha256")
        != binding.model_manifest_sha256

        or provenance.get("suricata_session")
        != binding.suricata_session

        or provenance.get("algorithm_version")
        != binding.algorithm_version

        or provenance.get("risk_policy_version")
        != binding.risk_policy_version
    ):

        return unavailable(
            "SECURITY_BINDING_CHANGED"
        )

    freshness = configuration["freshness"]

    limits = (
        (
            "authentication_age_seconds",
            "maximum_authentication_age_seconds",
            "AUTHENTICATION_EVIDENCE_EXPIRED"
        ),
        (
            "risk_age_seconds",
            "maximum_risk_age_seconds",
            "RISK_EVIDENCE_EXPIRED"
        ),
        (
            "incident_age_seconds",
            "maximum_incident_age_seconds",
            "INCIDENT_EVIDENCE_EXPIRED"
        )
    )

    for field, policy, reason in limits:

        original_age = assessment.get(field)

        if (
            not valid_number(original_age)
            or original_age < 0
            or not fresh(
                original_age + age,
                freshness[policy]
            )
        ):

            return unavailable(reason)

    original_authentication = (
        parse_timestamp(
            assessment["evaluated_at"]
        ).timestamp()

        - assessment[
            "authentication_age_seconds"
        ]
    )

    last_verified_at = identity.get(
        "last_verified_at"
    )

    if (
        type(last_verified_at) is not int

        or not math.isclose(
            original_authentication,
            last_verified_at,
            rel_tol=0,
            abs_tol=0.001
        )
    ):

        return unavailable(
            "AUTHENTICATION_CHANGED_SINCE_ASSESSMENT"
        )

    result.update({

        "current_decision": assessment["decision"],

        "record_status": "fresh",

        "behavioral_trust_score": assessment.get(
            "behavioral_trust_score"
        ),

        "risk_score": assessment.get(
            "risk_score"
        ),

        "advisory_eligible": (
            assessment["decision"] == "eligible"
        ),

        "reasons": list(
            assessment["reasons"]
        )
    })

    return result


def latest_assessment(connection, device_id):

    return connection.execute("""
        SELECT *

        FROM trust_assessments

        WHERE device_id = ?

        ORDER BY evaluated_at_us DESC

        LIMIT 1
    """, (device_id,)).fetchone()


def build_report(
    connection,
    device_ids,
    identities,
    configuration,
    binding,
    now
):

    connection.row_factory = sqlite3.Row

    devices = []

    for device_id in device_ids:

        row = latest_assessment(
            connection,
            device_id
        )

        identity = identities.get(device_id)

        try:

            assessment = (
                decode_assessment(row)

                if row is not None

                else None
            )

            view = current_view(
                assessment,
                identity,
                configuration,
                binding,
                now
            )

        except (
            ValueError,
            TypeError,
            KeyError,
            OverflowError
        ):

            view = current_view(
                None,
                identity,
                configuration,
                binding,
                now
            )

            view["record_status"] = "invalid"

            view["reasons"] = [
                "ASSESSMENT_INTEGRITY_FAILURE"
            ]

        devices.append({
            "device_id": device_id,

            "device_name": (
                identity.get("device_name")
                if identity
                else None
            ),

            **view
        })

    distribution = Counter(
        device["current_decision"]

        for device in devices
    )

    return {

        "generated_at": now.isoformat(),

        "device_count": len(devices),

        "current_decision_distribution": dict(
            distribution
        ),

        "fresh_assessments": sum(
            device["record_status"] == "fresh"
            for device in devices
        ),

        "stored_assessments": connection.execute("""
            SELECT COUNT(*)
            FROM trust_assessments
        """).fetchone()[0],

        "stored_transitions": connection.execute("""
            SELECT COUNT(*)
            FROM trust_transitions
        """).fetchone()[0],

        "network_authorization_granted": False,

        "automatic_quarantine": False,

        "devices": devices
    }


def device_timeline(connection, device_id, limit=20):

    if type(limit) is not int or not 1 <= limit <= 200:

        raise ValueError(
            "Invalid timeline limit"
        )

    connection.row_factory = sqlite3.Row

    rows = connection.execute("""
        SELECT *

        FROM trust_assessments

        WHERE device_id = ?

        ORDER BY evaluated_at_us DESC

        LIMIT ?
    """, (device_id, limit)).fetchall()

    history = []

    for row in rows:

        try:

            assessment = decode_assessment(row)

            history.append({
                "assessment_id": row["assessment_id"],
                "integrity": "consistent",
                "assessment": assessment
            })

        except (
            ValueError,
            TypeError,
            KeyError,
            OverflowError
        ):

            history.append({
                "assessment_id": row["assessment_id"],
                "integrity": "invalid",
                "assessment": None
            })

    transitions = connection.execute("""
        SELECT *

        FROM trust_transitions

        WHERE device_id = ?

        ORDER BY transition_id DESC

        LIMIT ?
    """, (device_id, limit)).fetchall()

    return {
        "device_id": device_id,

        "history": history,

        "transitions": [
            dict(row)
            for row in transitions
        ]
    }


def read_runtime_binding():

    intelligence = load_configuration(
        "intelligence.yaml",
        "intelligence"
    )

    risk = load_configuration(
        "risk.yaml",
        "risk"
    )

    cdcac = load_configuration(
        "cdcac.yaml",
        "cdcac"
    )

    reader = RuntimeBindingReader(

        model_version=intelligence[
            "model_version"
        ],

        risk_policy_version=risk[
            "policy_version"
        ],

        algorithm_version=cdcac[
            "algorithm_version"
        ],

        model_verifier=lambda: (
            verify_model_artifacts(intelligence)
        )
    )

    return reader()


def main():

    parser = argparse.ArgumentParser(
        description="Read-only trust intelligence analytics"
    )

    parser.add_argument(
        "--device",
        help="Include a specific device trust timeline"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=20
    )

    args = parser.parse_args()

    try:

        inventory = configured_inventory()

        if args.device and args.device not in inventory:

            raise ValueError("Unknown device identity")

        configuration = load_configuration(
            "trust.yaml",
            "trust"
        )

        binding = None

        runtime_status = "unavailable"

        try:

            binding = read_runtime_binding()

            runtime_status = "available"

        except (
            OSError,
            RuntimeError,
            ValueError,
            KeyError
        ):

            pass

        now = datetime.now(timezone.utc)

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

                credentials = credential_status(
                    connection
                )["credentials"]

                identities = {
                    item["device_id"]: item
                    for item in credentials
                }

                report = build_report(
                    connection,
                    sorted(inventory),
                    identities,
                    configuration,
                    binding,
                    now
                )

                report["runtime_status"] = runtime_status

                if args.device:

                    report["timeline"] = device_timeline(
                        connection,
                        args.device,
                        args.limit
                    )

            finally:

                connection.rollback()

    except (
        OSError,
        sqlite3.Error,
        RuntimeError,
        ValueError,
        KeyError
    ) as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr
        )

        return 1

    print(json.dumps(
        report,
        indent=2,
        allow_nan=False
    ))

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
