"""Adaptive zero-trust authorization decision point.

Communication policy matching and trust eligibility are
evaluated separately. A permit proposal is advisory and
does not grant actual network access.

Security evidence must originate from trusted internal
adapters, not from untrusted network clients.
"""

from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone

from gateway.authorization.policy import (
    AuthorizationPolicy
)

from gateway.trust.engine import (
    TrustEngine,
    valid_number
)


class AuthorizationEngine:

    def __init__(
        self,
        policy,
        trust_configuration
    ):

        if not isinstance(
            policy,
            AuthorizationPolicy
        ):

            raise ValueError(
                "Validated authorization policy required"
            )

        self.policy = policy

        self.trust_engine = TrustEngine(
            deepcopy(trust_configuration)
        )

    def evaluate(
        self,
        source_device,
        source_ip,
        destination_ip,
        protocol,
        destination_port,
        evidence=None,
        now=None
    ):

        now = (
            datetime.now(timezone.utc)
            if now is None
            else now
        )

        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):

            raise ValueError(
                "Timezone-aware evaluation required"
            )

        now = now.astimezone(timezone.utc)

        match = self.policy.match(
            source_device,
            source_ip,
            destination_ip,
            protocol,
            destination_port
        )

        result = {

            "evaluated_at": now.isoformat(),

            "authorization_policy_version":
                self.policy.policy_version,

            "authorization_policy_sha256":
                self.policy.policy_sha256,

            "trust_policy_version":
                self.trust_engine.policy_version,

            "decision": "deny",

            "assessment_status": "unavailable",

            "permit_proposed": False,

            "network_authorization_granted": False,

            "automatic_quarantine": False,

            "enforcement_mode": "advisory",

            "communication_policy_matched":
                match.matched,

            "rule_id": match.rule_id,

            "source_device": (
                source_device
                if isinstance(source_device, str)
                else None
            ),

            "destination_device":
                match.destination_device,

            "source_ip": (
                source_ip
                if isinstance(source_ip, str)
                else None
            ),

            "destination_ip": (
                destination_ip
                if isinstance(destination_ip, str)
                else None
            ),

            "protocol": (
                protocol
                if isinstance(protocol, str)
                else None
            ),

            "destination_port": (
                destination_port
                if type(destination_port) is int
                else None
            ),

            "endpoint_assessments": {},

            "security_binding": None,

            "reasons": []
        }

        def deny(reason, assessed=False):

            result["reasons"].append(reason)

            if assessed:

                result["assessment_status"] = "assessed"

            return result

        if not match.matched:

            return deny(
                match.reason,
                assessed=True
            )

        if not isinstance(evidence, Mapping):

            return deny(
                "SECURITY_EVIDENCE_UNAVAILABLE"
            )

        endpoint_requests = (

            (
                "source",
                source_device,
                source_ip
            ),

            (
                "destination",
                match.destination_device,
                destination_ip
            )
        )

        contexts = {}

        for role, device_id, address in endpoint_requests:

            prefix = role.upper()

            endpoint_evidence = evidence.get(device_id)

            if not isinstance(
                endpoint_evidence,
                Mapping
            ):

                return deny(
                    f"{prefix}_EVIDENCE_UNAVAILABLE"
                )

            identity = endpoint_evidence.get(
                "identity"
            )

            risk = endpoint_evidence.get(
                "risk"
            )

            context = endpoint_evidence.get(
                "context"
            )

            if not isinstance(identity, Mapping):

                return deny(
                    f"{prefix}_IDENTITY_UNAVAILABLE"
                )

            if identity.get("device_id") != device_id:

                return deny(
                    f"{prefix}_IDENTITY_MISMATCH"
                )

            if identity.get("ip_address") != address:

                return deny(
                    f"{prefix}_IDENTITY_ADDRESS_MISMATCH"
                )

            try:

                assessment = self.trust_engine.evaluate(
                    identity,
                    risk,
                    context,
                    now=now
                )

            except (
                ValueError,
                TypeError,
                KeyError,
                ArithmeticError
            ):

                return deny(
                    f"{prefix}_TRUST_EVALUATION_INVALID"
                )

            result["endpoint_assessments"][role] = {

                "device_id": device_id,

                "decision":
                    assessment["decision"],

                "assessment_status":
                    assessment["assessment_status"],

                "authorization_eligible":
                    assessment["authorization_eligible"],

                "risk_score":
                    assessment["risk_score"],

                "behavioral_trust_score":
                    assessment["behavioral_trust_score"],

                "identity_revision":
                    assessment["identity_revision"],

                "credential_fingerprint":
                    assessment["credential_fingerprint"],

                "authentication_age_seconds":
                    assessment["authentication_age_seconds"],

                "risk_age_seconds":
                    assessment["risk_age_seconds"],

                "incident_age_seconds":
                    assessment["incident_age_seconds"],

                "active_incident_ids":
                    assessment["active_incident_ids"],

                "reasons":
                    list(assessment["reasons"])
            }

            if (
                assessment["assessment_status"]
                != "assessed"
            ):

                return deny(
                    f"{prefix}_TRUST_UNAVAILABLE"
                )

            if (
                assessment["decision"] != "eligible"

                or assessment["authorization_eligible"]
                is not True
            ):

                return deny(
                    f"{prefix}_TRUST_NOT_ELIGIBLE",
                    assessed=True
                )

            if (
                assessment["network_authorization_granted"]
                is not False

                or assessment["automatic_quarantine"]
                is not False
            ):

                return deny(
                    f"{prefix}_TRUST_ENFORCEMENT_INVALID"
                )

            score = assessment["risk_score"]

            if (
                not valid_number(score)

                or not 0 <= score
                <= self.trust_engine.eligible_max
            ):

                return deny(
                    f"{prefix}_RISK_INCONSISTENT"
                )

            contexts[role] = context

        binding_fields = (

            "capture_session",

            "model_version",

            "model_manifest_sha256",

            "risk_policy_version",

            "incident_snapshot_at"
        )

        for field in binding_fields:

            if (
                contexts["source"].get(field)

                != contexts["destination"].get(field)
            ):

                return deny(
                    f"ENDPOINT_SECURITY_CONTEXT_MISMATCH:{field}"
                )

        result["security_binding"] = {

            field: contexts["source"][field]

            for field in binding_fields
        }

        result.update({

            "decision": "permit_proposal",

            "assessment_status": "assessed",

            "permit_proposed": True,

            "reasons": [
                "COMMUNICATION_POLICY_MATCHED",
                "SOURCE_TRUST_ELIGIBLE",
                "DESTINATION_TRUST_ELIGIBLE",
                "ENDPOINT_SECURITY_CONTEXT_CONSISTENT",
                "ALL_AUTHORIZATION_GATES_SATISFIED"
            ]
        })

        return result
