import sqlite3

from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone

from gateway.trust.evidence import (
    EvidenceError,
    SecurityBinding
)


RECOVERABLE_SOURCE_ERRORS = (
    OSError,
    sqlite3.Error,
    ValueError,
    KeyError,
    TypeError,
    RuntimeError
)


class TrustProcessor:

    def __init__(
        self,
        engine,
        storage,
        device_ids,
        identity_reader,
        binding_reader,
        evidence_reader,
        clock=None
    ):

        self.engine = engine

        self.storage = storage

        self.device_ids = tuple(device_ids)

        if (
            not self.device_ids
            or any(
                not isinstance(item, str)
                or not item
                for item in self.device_ids
            )
            or len(self.device_ids) != len(
                set(self.device_ids)
            )
        ):

            raise ValueError(
                "Invalid trust assessment inventory"
            )

        self.identity_reader = identity_reader

        self.binding_reader = binding_reader

        self.evidence_reader = evidence_reader

        self.clock = clock or (
            lambda: datetime.now(timezone.utc)
        )

    def read_identities(self):

        report = self.identity_reader()

        if not isinstance(report, Mapping):

            raise EvidenceError(
                "Invalid identity report"
            )

        credentials = report.get("credentials")

        if not isinstance(credentials, list):

            raise EvidenceError(
                "Invalid credential inventory"
            )

        identities = {}

        for identity in credentials:

            if not isinstance(identity, Mapping):

                raise EvidenceError(
                    "Invalid identity record"
                )

            device_id = identity.get("device_id")

            if device_id not in self.device_ids:

                raise EvidenceError(
                    "Unexpected identity inventory"
                )

            if device_id in identities:

                raise EvidenceError(
                    "Duplicate identity record"
                )

            identities[device_id] = dict(identity)

        return identities

    def read_binding(self):

        binding = self.binding_reader()

        if not isinstance(binding, SecurityBinding):

            raise EvidenceError(
                "Runtime security binding unavailable"
            )

        return binding

    @staticmethod
    def qualify_context(device_id, context, binding):

        if not isinstance(context, Mapping):

            return False

        expected = {
            "device_id": device_id,

            "capture_session": (
                binding.capture_session
            ),

            "suricata_session": (
                binding.suricata_session
            ),

            "model_version": (
                binding.model_version
            ),

            "model_manifest_sha256": (
                binding.model_manifest_sha256
            ),

            "risk_policy_version": (
                binding.risk_policy_version
            ),

            "algorithm_version": (
                binding.algorithm_version
            )
        }

        return all(
            context.get(key) == value

            for key, value
            in expected.items()
        )

    def run_cycle(self):

        source_errors = []

        identity_before = None

        identity_after = None

        binding_before = None

        binding_after = None

        evidence = {}

        try:

            identity_before = self.read_identities()

        except RECOVERABLE_SOURCE_ERRORS:

            source_errors.append(
                "IDENTITY_SOURCE_UNAVAILABLE"
            )

        try:

            binding_before = self.read_binding()

        except RECOVERABLE_SOURCE_ERRORS:

            source_errors.append(
                "SECURITY_BINDING_UNAVAILABLE"
            )

        if binding_before is not None:

            try:

                evidence = self.evidence_reader(
                    self.device_ids,
                    binding_before
                )

                if not isinstance(evidence, Mapping):

                    raise EvidenceError(
                        "Invalid security evidence report"
                    )

            except RECOVERABLE_SOURCE_ERRORS:

                evidence = {}

                source_errors.append(
                    "SECURITY_EVIDENCE_UNAVAILABLE"
                )

        try:

            binding_after = self.read_binding()

        except RECOVERABLE_SOURCE_ERRORS:

            source_errors.append(
                "SECURITY_BINDING_RECHECK_FAILED"
            )

        if (
            binding_before is not None
            and binding_after is not None
            and binding_before != binding_after
        ):

            source_errors.append(
                "SECURITY_BINDING_CHANGED_DURING_ASSESSMENT"
            )

        try:

            identity_after = self.read_identities()

        except RECOVERABLE_SOURCE_ERRORS:

            source_errors.append(
                "IDENTITY_RECHECK_FAILED"
            )

        now = self.clock()

        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
        ):

            raise ValueError(
                "Invalid assessment clock"
            )

        assessments = []

        for device_id in self.device_ids:

            reasons = list(source_errors)

            previous_identity = (
                identity_before.get(device_id)
                if identity_before is not None
                else None
            )

            current_identity = (
                identity_after.get(device_id)
                if identity_after is not None
                else None
            )

            selected_identity = (
                current_identity
                or previous_identity
                or {"device_id": device_id}
            )

            if current_identity is None:

                reasons.append(
                    "DEVICE_IDENTITY_UNAVAILABLE"
                )

            if (
                identity_before is not None
                and identity_after is not None
                and previous_identity != current_identity
            ):

                reasons.append(
                    "DEVICE_IDENTITY_CHANGED_DURING_ASSESSMENT"
                )

            collected = evidence.get(device_id)

            if not isinstance(collected, Mapping):

                collected = {}

                reasons.append(
                    "DEVICE_SECURITY_EVIDENCE_UNAVAILABLE"
                )

            context = collected.get("context")

            risk = collected.get("risk")

            diagnostics = collected.get(
                "diagnostics", []
            )

            if (
                not isinstance(diagnostics, list)
                or any(
                    not isinstance(item, str)
                    for item in diagnostics
                )
            ):

                reasons.append(
                    "INVALID_EVIDENCE_DIAGNOSTICS"
                )

                diagnostics = []

            if binding_before is not None:

                if not self.qualify_context(
                    device_id,
                    context,
                    binding_before
                ):

                    reasons.append(
                        "DEVICE_SECURITY_CONTEXT_MISMATCH"
                    )

            if reasons:

                result = self.engine.evaluate(
                    selected_identity,
                    None,
                    None,
                    now=now
                )

                result.update({
                    "decision": "denied",
                    "assessment_status": "unavailable",
                    "authorization_eligible": False,
                    "behavioral_trust_score": None,
                    "risk_score": None
                })

                result["reasons"] = list(
                    dict.fromkeys(
                        reasons + result["reasons"]
                    )
                )

            else:

                result = self.engine.evaluate(
                    selected_identity,
                    risk,
                    context,
                    now=now
                )

            result["source_diagnostics"] = (
                diagnostics
            )

            result["evidence_provenance"] = {

                "context_consistent": not bool(reasons),

                "suricata_session": (
                    context.get("suricata_session")
                    if not reasons
                    and isinstance(context, Mapping)
                    else None
                ),

                "algorithm_version": (
                    context.get("algorithm_version")
                    if not reasons
                    and isinstance(context, Mapping)
                    else None
                ),

                "incident_snapshot_id": (
                    context.get("incident_snapshot_id")
                    if not reasons
                    and isinstance(context, Mapping)
                    else None
                ),

                "risk_window_end": (
                    risk.get("window_end")
                    if not reasons
                    and isinstance(risk, Mapping)
                    else None
                ),

                "risk_policy_version": (
                    risk.get("policy_version")
                    if not reasons
                    and isinstance(risk, Mapping)
                    else None
                )
            }

            assessments.append(result)

        records = self.storage.record_many(
            assessments
        )

        distribution = Counter(
            item["decision"]
            for item in assessments
        )

        return {
            "evaluated_at": now.isoformat(),

            "devices_assessed": len(assessments),

            "assessments_inserted": sum(
                item["inserted"]
                for item in records
            ),

            "transitions_created": sum(
                item["transition_created"]
                for item in records
            ),

            "decision_distribution": dict(distribution),

            "source_errors": source_errors,

            "assessments": assessments,

            "network_authorization_granted": False,

            "automatic_quarantine": False
        }
