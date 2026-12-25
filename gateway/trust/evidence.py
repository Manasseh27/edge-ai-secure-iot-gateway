import json
import sqlite3

from dataclasses import dataclass
from pathlib import Path

from gateway.trust.engine import (
    valid_fingerprint,
    valid_number
)


ACTIVE_INCIDENT_STATES = (
    "open",
    "acknowledged",
    "investigating"
)


class EvidenceError(RuntimeError):

    pass


@dataclass(frozen=True, slots=True)
class SecurityBinding:

    capture_session: str

    suricata_session: str

    model_version: str

    model_manifest_sha256: str

    risk_policy_version: str

    algorithm_version: str

    def __post_init__(self):

        for name in (
            "capture_session",
            "suricata_session",
            "model_version",
            "risk_policy_version",
            "algorithm_version"
        ):

            value = getattr(self, name)

            if (
                not isinstance(value, str)
                or not value.strip()
            ):

                raise ValueError(
                    f"Invalid security binding: {name}"
                )

        if not valid_fingerprint(
            self.model_manifest_sha256
        ):

            raise ValueError(
                "Invalid model manifest fingerprint"
            )


def connect_telemetry_readonly(database):

    path = Path(database).resolve(strict=True)

    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=5
    )

    connection.row_factory = sqlite3.Row

    connection.execute(
        "PRAGMA query_only = ON"
    )

    return connection


def decode_risk_record(row):

    if row is None:

        return None

    row = dict(row)

    try:

        payload = json.loads(row["payload"])

        if not isinstance(payload, dict):

            raise EvidenceError(
                "Invalid risk payload structure"
            )

        for field in (
            "device_id",
            "capture_session",
            "window_end",
            "model_version",
            "model_manifest_sha256",
            "policy_version",
            "assessment_status",
            "risk_level",
            "evaluated_at"
        ):

            if payload.get(field) != row[field]:

                raise EvidenceError(
                    f"Risk record mismatch: {field}"
                )

        score = payload["risk_score"]

        if score is not None:

            if (
                not valid_number(score)
                or not 0 <= score <= 100
            ):

                raise EvidenceError(
                    "Invalid risk score"
                )

        if score != row["risk_score"]:

            raise EvidenceError(
                "Risk score record mismatch"
            )

        containment = payload[
            "containment_candidate"
        ]

        if type(containment) is not bool:

            raise EvidenceError(
                "Invalid containment evidence"
            )

        if row["containment_candidate"] not in (0, 1):

            raise EvidenceError(
                "Invalid stored containment flag"
            )

        if containment != bool(
            row["containment_candidate"]
        ):

            raise EvidenceError(
                "Containment record mismatch"
            )

        return payload

    except (
        KeyError,
        TypeError,
        ValueError
    ) as error:

        raise EvidenceError(
            "Malformed risk evidence"
        ) from error


class SecurityEvidenceAdapter:

    def __init__(self, connection):

        self.connection = connection

        self.connection.row_factory = sqlite3.Row

    def capture_validated(self, session):

        row = self.connection.execute("""
            SELECT status

            FROM capture_quality

            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (session,)).fetchone()

        return bool(
            row is not None
            and row["status"] == "validated"
        )

    def latest_risk(self, device_id, binding):

        row = self.connection.execute("""
            SELECT *

            FROM risk_results

            WHERE device_id = ?

              AND capture_session = ?

              AND model_version = ?

              AND model_manifest_sha256 = ?

              AND policy_version = ?

            ORDER BY window_end DESC

            LIMIT 1
        """, (
            device_id,
            binding.capture_session,
            binding.model_version,
            binding.model_manifest_sha256,
            binding.risk_policy_version
        )).fetchone()

        return decode_risk_record(row)

    def latest_incident_snapshot(self, binding):

        row = self.connection.execute("""
            SELECT
                snapshot_id,
                capture_session,
                suricata_session,
                algorithm_version,
                generated_at,
                status

            FROM cdcac_snapshots

            WHERE capture_session = ?

              AND suricata_session = ?

              AND algorithm_version = ?

            ORDER BY generated_at DESC,
                     snapshot_id DESC

            LIMIT 1
        """, (
            binding.capture_session,
            binding.suricata_session,
            binding.algorithm_version
        )).fetchone()

        if row is None:

            return None

        return dict(row)

    def active_incidents(self):

        rows = self.connection.execute("""
            SELECT
                incident_id,
                device_path,
                status

            FROM security_incidents

            WHERE status IN (?, ?, ?)

            ORDER BY incident_id
        """, ACTIVE_INCIDENT_STATES).fetchall()

        associations = {}

        for row in rows:

            incident_id = row["incident_id"]

            try:

                devices = json.loads(
                    row["device_path"]
                )

            except (ValueError, TypeError) as error:

                raise EvidenceError(
                    "Malformed incident device path"
                ) from error

            if (
                not isinstance(incident_id, str)
                or not incident_id
                or not isinstance(devices, list)
                or not devices
                or any(
                    not isinstance(device, str)
                    or not device
                    for device in devices
                )
            ):

                raise EvidenceError(
                    "Invalid incident device association"
                )

            for device_id in set(devices):

                associations.setdefault(
                    device_id,
                    set()
                ).add(incident_id)

        return {
            device_id: sorted(incident_ids)

            for device_id, incident_ids
            in associations.items()
        }

    def collect(self, device_ids, binding):

        if not isinstance(binding, SecurityBinding):

            raise ValueError(
                "Qualified security binding required"
            )

        device_ids = list(device_ids)

        if (
            not device_ids
            or any(
                not isinstance(device_id, str)
                or not device_id
                for device_id in device_ids
            )
            or len(device_ids) != len(set(device_ids))
        ):

            raise ValueError(
                "Invalid device assessment inventory"
            )

        if self.connection.in_transaction:

            raise RuntimeError(
                "Evidence collection requires an idle connection"
            )

        results = {}

        self.connection.execute("BEGIN")

        try:

            validated = self.capture_validated(
                binding.capture_session
            )

            snapshot = self.latest_incident_snapshot(
                binding
            )

            incident_error = None

            try:

                associations = self.active_incidents()

            except EvidenceError as error:

                associations = None

                incident_error = str(error)

            incident_available = (
                snapshot is not None
                and snapshot["status"] == "available"
                and associations is not None
            )

            for device_id in device_ids:

                diagnostics = []

                if not validated:

                    diagnostics.append(
                        "CAPTURE_NOT_VALIDATED"
                    )

                try:

                    risk = self.latest_risk(
                        device_id,
                        binding
                    )

                except EvidenceError as error:

                    risk = None

                    diagnostics.append(
                        f"RISK_EVIDENCE_INVALID:{error}"
                    )

                if risk is None:

                    diagnostics.append(
                        "RISK_EVIDENCE_UNAVAILABLE"
                    )

                if not incident_available:

                    diagnostics.append(
                        "INCIDENT_EVIDENCE_UNAVAILABLE"
                    )

                if incident_error:

                    diagnostics.append(
                        incident_error
                    )

                context = {
                    "device_id": device_id,

                    "capture_session": (
                        binding.capture_session
                    ),

                    "suricata_session": (
                        binding.suricata_session
                    ),

                    "capture_validated": validated,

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
                    ),

                    "incident_snapshot_id": (
                        snapshot["snapshot_id"]
                        if snapshot is not None
                        else None
                    ),

                    "incident_snapshot_at": (
                        snapshot["generated_at"]
                        if incident_available
                        else None
                    ),

                    "active_incident_ids": (
                        associations.get(device_id, [])
                        if incident_available
                        else None
                    )
                }

                results[device_id] = {
                    "risk": risk,
                    "context": context,
                    "diagnostics": diagnostics
                }

        except sqlite3.Error as error:

            raise EvidenceError(
                "Security evidence database unavailable"
            ) from error

        finally:

            self.connection.rollback()

        return results
