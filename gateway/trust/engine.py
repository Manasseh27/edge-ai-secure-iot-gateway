import math
import re

from collections.abc import Mapping
from datetime import datetime, timezone


SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")


def valid_fingerprint(value):

    return (
        isinstance(value, str)
        and SHA256_PATTERN.fullmatch(value) is not None
    )


def valid_number(value):

    return (
        type(value) in (int, float)
        and math.isfinite(value)
    )


def parse_timestamp(value):

    if not isinstance(value, str):
        raise ValueError("Invalid timestamp")

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        raise ValueError("Timezone required")

    return timestamp.astimezone(timezone.utc)


def timestamp_age(value, now):

    try:

        return (
            now - parse_timestamp(value)
        ).total_seconds()

    except (ValueError, TypeError, OverflowError):

        return None


def fresh(age, maximum):

    return (
        valid_number(age)
        and 0 <= age <= maximum
    )


class TrustEngine:

    def __init__(self, configuration):

        self.policy_version = configuration["policy_version"]

        if (
            not isinstance(self.policy_version, str)
            or not self.policy_version.strip()
        ):
            raise ValueError("Invalid trust policy version")

        freshness = configuration["freshness"]

        self.authentication_age = freshness[
            "maximum_authentication_age_seconds"
        ]

        self.risk_age = freshness[
            "maximum_risk_age_seconds"
        ]

        self.incident_age = freshness[
            "maximum_incident_age_seconds"
        ]

        for value in (
            self.authentication_age,
            self.risk_age,
            self.incident_age
        ):

            if not valid_number(value) or value <= 0:
                raise ValueError("Invalid freshness policy")

        thresholds = configuration["thresholds"]

        self.eligible_max = thresholds["eligible_risk_max"]

        self.restricted_max = thresholds[
            "restricted_risk_max"
        ]

        if not all(
            valid_number(value)
            for value in (
                self.eligible_max,
                self.restricted_max
            )
        ):
            raise ValueError("Invalid risk thresholds")

        if not (
            0 <= self.eligible_max
            < self.restricted_max < 100
        ):
            raise ValueError("Invalid risk threshold ordering")

        enforcement = configuration["enforcement"]

        if (
            enforcement["mode"] != "advisory"
            or enforcement["automatic_authorization"] is not False
            or enforcement["automatic_quarantine"] is not False
        ):
            raise ValueError(
                "Trust engine requires advisory enforcement"
            )

    def evaluate(
        self,
        identity,
        risk,
        context,
        now=None
    ):

        now = now or datetime.now(timezone.utc)

        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
        ):
            raise ValueError("Timezone-aware evaluation required")

        now = now.astimezone(timezone.utc)

        if not isinstance(identity, Mapping):
            identity = {}

        result = {
            "device_id": identity.get("device_id"),
            "trust_policy_version": self.policy_version,
            "evaluated_at": now.isoformat(),
            "decision": "denied",
            "assessment_status": "unavailable",
            "authorization_eligible": False,
            "network_authorization_granted": False,
            "automatic_quarantine": False,
            "behavioral_trust_score": None,
            "risk_score": None,
            "authentication_age_seconds": None,
            "risk_age_seconds": None,
            "incident_age_seconds": None,
            "active_incident_ids": [],
            "capture_session": None,
            "model_version": None,
            "model_manifest_sha256": None,
            "identity_revision": identity.get("revision"),
            "credential_fingerprint": identity.get(
                "credential_fingerprint"
            ),
            "reasons": []
        }

        def reject(reason, assessed=False):

            result["reasons"].append(reason)

            if assessed:

                result["assessment_status"] = "assessed"

            return result

        device_id = identity.get("device_id")

        if not isinstance(device_id, str) or not device_id:
            return reject("IDENTITY_UNKNOWN")

        if identity.get("identity_state") != "enrolled":
            return reject("IDENTITY_NOT_ENROLLED", True)

        if identity.get("credential_state") != "active":
            return reject("CREDENTIAL_NOT_ACTIVE", True)

        revision = identity.get("revision")

        if type(revision) is not int or revision <= 0:
            return reject("IDENTITY_REVISION_INVALID")

        if not valid_fingerprint(
            identity.get("credential_fingerprint")
        ):
            return reject("CREDENTIAL_FINGERPRINT_INVALID")

        last_verified = identity.get("last_verified_at")

        if type(last_verified) is not int or last_verified <= 0:
            return reject("AUTHENTICATION_UNAVAILABLE")

        authentication_age = now.timestamp() - last_verified

        result["authentication_age_seconds"] = (
            authentication_age
        )

        if not fresh(
            authentication_age,
            self.authentication_age
        ):
            return reject("AUTHENTICATION_STALE_OR_INVALID")

        if not isinstance(context, Mapping):
            return reject("SECURITY_CONTEXT_UNAVAILABLE")

        if context.get("device_id") != device_id:
            return reject("SECURITY_CONTEXT_DEVICE_MISMATCH")

        if context.get("capture_validated") is not True:
            return reject("CAPTURE_NOT_VALIDATED")

        for field in (
            "capture_session",
            "model_version",
            "risk_policy_version"
        ):

            value = context.get(field)

            if not isinstance(value, str) or not value:
                return reject("SECURITY_CONTEXT_INVALID")

        if not valid_fingerprint(
            context.get("model_manifest_sha256")
        ):
            return reject("EXPECTED_MODEL_DIGEST_INVALID")

        result["capture_session"] = context["capture_session"]

        result["model_version"] = context["model_version"]

        result["model_manifest_sha256"] = context[
            "model_manifest_sha256"
        ]

        if not isinstance(risk, Mapping):
            return reject("RISK_INTELLIGENCE_UNAVAILABLE")

        if risk.get("device_id") != device_id:
            return reject("RISK_DEVICE_MISMATCH")

        bindings = {
            "capture_session": "capture_session",
            "model_version": "model_version",
            "model_manifest_sha256": "model_manifest_sha256",
            "policy_version": "risk_policy_version"
        }

        for risk_field, context_field in bindings.items():

            if risk.get(risk_field) != context.get(context_field):

                return reject(
                    f"RISK_BINDING_MISMATCH:{risk_field}"
                )

        if risk.get("assessment_status") != "assessed":
            return reject("RISK_NOT_ASSESSED")

        window_age = timestamp_age(
            risk.get("window_end"),
            now
        )

        evaluation_age = timestamp_age(
            risk.get("evaluated_at"),
            now
        )

        result["risk_age_seconds"] = window_age

        if not fresh(window_age, self.risk_age):
            return reject("RISK_WINDOW_STALE_OR_INVALID")

        if not fresh(evaluation_age, self.risk_age):
            return reject("RISK_EVALUATION_STALE_OR_INVALID")

        if evaluation_age > window_age:
            return reject("RISK_TIMESTAMP_ORDER_INVALID")

        score = risk.get("risk_score")

        if not valid_number(score) or not 0 <= score <= 100:
            return reject("RISK_SCORE_INVALID")

        containment = risk.get("containment_candidate")

        if type(containment) is not bool:
            return reject("CONTAINMENT_EVIDENCE_INVALID")

        result["risk_score"] = float(score)

        incident_age = timestamp_age(
            context.get("incident_snapshot_at"),
            now
        )

        result["incident_age_seconds"] = incident_age

        if not fresh(incident_age, self.incident_age):
            return reject("INCIDENT_INTELLIGENCE_STALE_OR_INVALID")

        incidents = context.get("active_incident_ids")

        if (
            not isinstance(incidents, (list, tuple))
            or any(
                not isinstance(item, str) or not item
                for item in incidents
            )
        ):
            return reject("INCIDENT_INTELLIGENCE_UNAVAILABLE")

        result["active_incident_ids"] = sorted(set(incidents))

        result["assessment_status"] = "assessed"

        result["behavioral_trust_score"] = round(
            100 - score,
            2
        )

        if containment:
            return reject("CONTAINMENT_CANDIDATE", True)

        if incidents:
            return reject("ACTIVE_SECURITY_INCIDENT", True)

        if score > self.restricted_max:
            return reject("BEHAVIORAL_RISK_EXCEEDED", True)

        if score > self.eligible_max:

            result["decision"] = "restricted"

            result["reasons"].append(
                "ELEVATED_BEHAVIORAL_RISK"
            )

            return result

        result["decision"] = "eligible"

        result["authorization_eligible"] = True

        result["reasons"].append(
            "ALL_TRUST_POLICY_GATES_SATISFIED"
        )

        return result
