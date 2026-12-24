import hashlib
import json
import secrets
import time
import uuid

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey
)

from gateway.identity.registry import (
    canonical_json,
    utc_now
)


PROTOCOL = "edge-gateway-device-proof-v1"

CHALLENGE_TTL_SECONDS = 60


class CredentialError(RuntimeError):
    pass


def key_fingerprint(public_key):

    if not isinstance(public_key, bytes):
        raise ValueError("Public key must be bytes")

    if len(public_key) != 32:
        raise ValueError("Invalid Ed25519 public key length")

    Ed25519PublicKey.from_public_bytes(public_key)

    return hashlib.sha256(public_key).hexdigest()


def signing_message(payload):

    return canonical_json(payload).encode("utf-8")


class CredentialStore:

    def __init__(
        self,
        connection,
        actor,
        clock=time.time
    ):

        if not isinstance(actor, str) or not actor.strip():

            raise ValueError("Credential actor required")

        self.connection = connection
        self.actor = actor.strip()
        self.clock = clock

        self.initialize()

    def initialize(self):

        if self.connection.in_transaction:

            raise RuntimeError("Unexpected active transaction")

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS device_credentials (

                device_id TEXT PRIMARY KEY,

                public_key BLOB NOT NULL
                    CHECK (length(public_key) = 32),

                fingerprint TEXT NOT NULL UNIQUE,

                credential_state TEXT NOT NULL CHECK (
                    credential_state IN (
                        'pending',
                        'active'
                    )
                ),

                approved_at TEXT NOT NULL,

                enrolled_at TEXT,

                last_verified_at INTEGER,

                FOREIGN KEY (device_id)
                    REFERENCES device_identities(device_id)
            );

            CREATE TABLE IF NOT EXISTS identity_challenges (

                challenge_id TEXT PRIMARY KEY,

                device_id TEXT NOT NULL,

                purpose TEXT NOT NULL CHECK (
                    purpose IN (
                        'enrollment',
                        'authentication'
                    )
                ),

                credential_fingerprint TEXT NOT NULL,

                identity_revision INTEGER NOT NULL,

                payload TEXT NOT NULL,

                issued_at INTEGER NOT NULL,

                expires_at INTEGER NOT NULL,

                consumed_at INTEGER,

                CHECK (expires_at > issued_at),

                FOREIGN KEY (device_id)
                    REFERENCES device_identities(device_id)
            );

            CREATE INDEX IF NOT EXISTS
                idx_identity_challenge_device

            ON identity_challenges (
                device_id,
                purpose,
                consumed_at
            );
        """)

        self.connection.commit()

    def audit(self, device_id, action, metadata):

        if not self.connection.in_transaction:

            raise RuntimeError(
                "Identity audit requires a transaction"
            )

        self.connection.execute("""
            INSERT INTO identity_audit_log (
                device_id,
                action,
                actor,
                metadata,
                created_at
            )

            VALUES (?, ?, ?, ?, ?)
        """, (
            device_id,
            action,
            self.actor,
            canonical_json(metadata),
            utc_now()
        ))

    def approve_key(self, device_id, public_key):

        fingerprint = key_fingerprint(public_key)

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            identity = self.connection.execute("""
                SELECT identity_state
                FROM device_identities
                WHERE device_id = ?
            """, (device_id,)).fetchone()

            if (
                identity is None
                or identity[0] != "registered"
            ):

                raise CredentialError(
                    "Device is not eligible for enrollment"
                )

            existing = self.connection.execute("""
                SELECT fingerprint, credential_state
                FROM device_credentials
                WHERE device_id = ?
            """, (device_id,)).fetchone()

            if existing:

                if (
                    existing[0] == fingerprint
                    and existing[1] == "pending"
                ):

                    return {
                        "device_id": device_id,
                        "fingerprint": fingerprint,
                        "status": "already_approved"
                    }

                raise CredentialError(
                    "Device already has a credential"
                )

            duplicate = self.connection.execute("""
                SELECT device_id
                FROM device_credentials
                WHERE fingerprint = ?
            """, (fingerprint,)).fetchone()

            if duplicate:

                raise CredentialError(
                    "Public key already assigned to another device"
                )

            self.connection.execute("""
                INSERT INTO device_credentials (
                    device_id,
                    public_key,
                    fingerprint,
                    credential_state,
                    approved_at
                )

                VALUES (?, ?, ?, 'pending', ?)
            """, (
                device_id,
                public_key,
                fingerprint,
                utc_now()
            ))

            self.connection.execute("""
                UPDATE device_identities
                SET revision = revision + 1,
                    updated_at = ?
                WHERE device_id = ?
            """, (
                utc_now(),
                device_id
            ))

            self.audit(
                device_id,
                "credential_approved",
                {"fingerprint": fingerprint}
            )

        return {
            "device_id": device_id,
            "fingerprint": fingerprint,
            "status": "approved_pending_proof"
        }

    def issue_challenge(self, device_id, purpose):

        if purpose not in (
            "enrollment",
            "authentication"
        ):

            raise ValueError("Invalid challenge purpose")

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            row = self.connection.execute("""
                SELECT i.identity_state,
                       i.revision,
                       c.fingerprint,
                       c.credential_state

                FROM device_identities i

                JOIN device_credentials c
                  ON c.device_id = i.device_id

                WHERE i.device_id = ?
            """, (device_id,)).fetchone()

            expected = (
                ("registered", "pending")
                if purpose == "enrollment"
                else ("enrolled", "active")
            )

            if (
                row is None
                or (row[0], row[3]) != expected
            ):

                raise CredentialError(
                    "Device has no eligible credential"
                )

            issued = int(self.clock())

            challenge_id = str(uuid.uuid4())

            payload = {
                "protocol": PROTOCOL,
                "challenge_id": challenge_id,
                "device_id": device_id,
                "purpose": purpose,
                "credential_fingerprint": row[2],
                "identity_revision": row[1],
                "nonce": secrets.token_hex(32),
                "issued_at": issued,
                "expires_at": issued + CHALLENGE_TTL_SECONDS
            }

            # Invalidate older outstanding challenges
            # for this device and purpose.

            self.connection.execute("""
                UPDATE identity_challenges
                SET consumed_at = ?

                WHERE device_id = ?
                  AND purpose = ?
                  AND consumed_at IS NULL
            """, (
                issued,
                device_id,
                purpose
            ))

            self.connection.execute("""
                INSERT INTO identity_challenges (
                    challenge_id,
                    device_id,
                    purpose,
                    credential_fingerprint,
                    identity_revision,
                    payload,
                    issued_at,
                    expires_at
                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                challenge_id,
                device_id,
                purpose,
                row[2],
                row[1],
                canonical_json(payload),
                issued,
                payload["expires_at"]
            ))

            self.audit(
                device_id,
                "challenge_issued",
                {
                    "challenge_id": challenge_id,
                    "purpose": purpose
                }
            )

        return payload

    def verify_challenge(self, challenge_id, signature):

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            row = self.connection.execute("""
                SELECT ch.*,
                       i.identity_state,
                       i.revision AS current_revision,
                       c.public_key,
                       c.fingerprint AS current_fingerprint,
                       c.credential_state

                FROM identity_challenges ch

                JOIN device_identities i
                  ON ch.device_id = i.device_id

                LEFT JOIN device_credentials c
                  ON ch.device_id = c.device_id

                WHERE ch.challenge_id = ?
            """, (challenge_id,)).fetchone()

            if row is None:

                return {
                    "verified": False,
                    "reason": "unknown_challenge"
                }

            if row["consumed_at"] is not None:

                return {
                    "verified": False,
                    "reason": "challenge_already_used"
                }

            now = int(self.clock())

            # Consume the challenge regardless of whether
            # the proof subsequently succeeds or fails.

            self.connection.execute("""
                UPDATE identity_challenges
                SET consumed_at = ?
                WHERE challenge_id = ?
            """, (
                now,
                challenge_id
            ))

            device_id = row["device_id"]
            purpose = row["purpose"]

            expected = (
                ("registered", "pending")
                if purpose == "enrollment"
                else ("enrolled", "active")
            )

            reason = None

            if not row["issued_at"] <= now < row["expires_at"]:

                reason = "expired_or_invalid_time"

            elif (
                row["credential_fingerprint"]
                != row["current_fingerprint"]

                or row["identity_revision"]
                != row["current_revision"]

                or (
                    row["identity_state"],
                    row["credential_state"]
                ) != expected
            ):

                reason = "stale_or_ineligible_identity"

            elif (
                not isinstance(signature, bytes)
                or len(signature) != 64
            ):

                reason = "invalid_signature_format"

            else:

                try:

                    public_key = Ed25519PublicKey.from_public_bytes(
                        row["public_key"]
                    )

                    payload = json.loads(row["payload"])

                    public_key.verify(
                        signature,
                        signing_message(payload)
                    )

                except (InvalidSignature, ValueError):

                    reason = "invalid_signature"

            if reason is not None:

                self.audit(
                    device_id,
                    "proof_rejected",
                    {
                        "challenge_id": challenge_id,
                        "purpose": purpose,
                        "reason": reason
                    }
                )

                return {
                    "verified": False,
                    "reason": reason
                }

            if purpose == "enrollment":

                self.connection.execute("""
                    UPDATE device_credentials

                    SET credential_state = 'active',
                        enrolled_at = ?,
                        last_verified_at = ?

                    WHERE device_id = ?
                """, (
                    utc_now(),
                    now,
                    device_id
                ))

                self.connection.execute("""
                    UPDATE device_identities

                    SET identity_state = 'enrolled',
                        revision = revision + 1,
                        updated_at = ?

                    WHERE device_id = ?
                """, (
                    utc_now(),
                    device_id
                ))

                action = "device_enrolled"

            else:

                self.connection.execute("""
                    UPDATE device_credentials

                    SET last_verified_at = ?

                    WHERE device_id = ?
                """, (
                    now,
                    device_id
                ))

                action = "device_authenticated"

            self.audit(
                device_id,
                action,
                {
                    "challenge_id": challenge_id,
                    "purpose": purpose,
                    "fingerprint": row["current_fingerprint"]
                }
            )

        return {
            "verified": True,
            "device_id": device_id,
            "purpose": purpose,
            "network_authorization_granted": False
        }
