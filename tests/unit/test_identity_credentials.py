import sqlite3

import pytest

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from gateway.identity.registry import IdentityStore

from gateway.identity.credentials import (
    CredentialStore,
    CredentialError,
    signing_message,
    key_fingerprint
)


def public_bytes(private):

    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


@pytest.fixture
def environment():

    connection = sqlite3.connect(":memory:")

    registry = IdentityStore(connection)

    registry.sync_inventory([
        {
            "id": "IOT-001",
            "ip": "10.10.10.11",
            "name": "IP Camera",
            "type": "camera"
        },
        {
            "id": "IOT-002",
            "ip": "10.10.10.12",
            "name": "HVAC Controller",
            "type": "hvac"
        }
    ], "test-admin")

    clock = [1000]

    credentials = CredentialStore(
        connection,
        actor="test-admin",
        clock=lambda: clock[0]
    )

    private = Ed25519PrivateKey.generate()

    yield registry, credentials, private, clock

    connection.close()


def approve(environment):

    _, credentials, private, _ = environment

    return credentials.approve_key(
        "IOT-001",
        public_bytes(private)
    )


def enroll(environment):

    _, credentials, private, _ = environment

    approve(environment)

    challenge = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    signature = private.sign(
        signing_message(challenge)
    )

    return credentials.verify_challenge(
        challenge["challenge_id"],
        signature
    )


def test_key_fingerprint(environment):

    _, _, private, _ = environment

    assert len(
        key_fingerprint(public_bytes(private))
    ) == 64


def test_approval_does_not_enroll(environment):

    registry, _, _, _ = environment

    approve(environment)

    assert registry.resolve(
        "IOT-001"
    )["identity_state"] == "registered"


def test_valid_cryptographic_enrollment(environment):

    registry, _, _, _ = environment

    result = enroll(environment)

    assert result["verified"] is True

    assert registry.resolve(
        "IOT-001"
    )["identity_state"] == "enrolled"


def test_unapproved_enrollment_rejected(environment):

    _, credentials, _, _ = environment

    with pytest.raises(CredentialError):

        credentials.issue_challenge(
            "IOT-001",
            "enrollment"
        )


def test_duplicate_public_key_rejected(environment):

    _, credentials, private, _ = environment

    approve(environment)

    with pytest.raises(CredentialError):

        credentials.approve_key(
            "IOT-002",
            public_bytes(private)
        )


def test_repeated_approval(environment):

    approve(environment)

    result = approve(environment)

    assert result["status"] == "already_approved"


def test_wrong_private_key_rejected(environment):

    registry, credentials, _, _ = environment

    approve(environment)

    challenge = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    wrong_key = Ed25519PrivateKey.generate()

    signature = wrong_key.sign(
        signing_message(challenge)
    )

    result = credentials.verify_challenge(
        challenge["challenge_id"],
        signature
    )

    assert not result["verified"]

    assert registry.resolve(
        "IOT-001"
    )["identity_state"] == "registered"


def test_replay_rejected(environment):

    _, credentials, private, _ = environment

    approve(environment)

    challenge = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    signature = private.sign(
        signing_message(challenge)
    )

    first = credentials.verify_challenge(
        challenge["challenge_id"],
        signature
    )

    second = credentials.verify_challenge(
        challenge["challenge_id"],
        signature
    )

    assert first["verified"]
    assert not second["verified"]

    assert second["reason"] == "challenge_already_used"


def test_expired_challenge_rejected(environment):

    _, credentials, private, clock = environment

    approve(environment)

    challenge = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    signature = private.sign(
        signing_message(challenge)
    )

    clock[0] += 60

    result = credentials.verify_challenge(
        challenge["challenge_id"],
        signature
    )

    assert not result["verified"]

    assert result["reason"] == "expired_or_invalid_time"


def test_tampered_challenge_rejected(environment):

    _, credentials, private, _ = environment

    approve(environment)

    challenge = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    challenge_id = challenge["challenge_id"]

    challenge["device_id"] = "IOT-002"

    signature = private.sign(
        signing_message(challenge)
    )

    result = credentials.verify_challenge(
        challenge_id,
        signature
    )

    assert not result["verified"]


def test_new_challenge_invalidates_previous(environment):

    _, credentials, private, _ = environment

    approve(environment)

    first = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    result = credentials.verify_challenge(
        first["challenge_id"],
        private.sign(signing_message(first))
    )

    assert not result["verified"]

    assert result["reason"] == "challenge_already_used"


def test_failed_signature_consumes_challenge(environment):

    _, credentials, private, _ = environment

    approve(environment)

    challenge = credentials.issue_challenge(
        "IOT-001",
        "enrollment"
    )

    first = credentials.verify_challenge(
        challenge["challenge_id"],
        b"invalid"
    )

    second = credentials.verify_challenge(
        challenge["challenge_id"],
        private.sign(signing_message(challenge))
    )

    assert not first["verified"]
    assert not second["verified"]


def test_enrolled_device_authentication(environment):

    _, credentials, private, _ = environment

    assert enroll(environment)["verified"]

    challenge = credentials.issue_challenge(
        "IOT-001",
        "authentication"
    )

    result = credentials.verify_challenge(
        challenge["challenge_id"],
        private.sign(signing_message(challenge))
    )

    assert result["verified"]
    assert result["purpose"] == "authentication"

    assert result["network_authorization_granted"] is False


def test_unenrolled_authentication_rejected(environment):

    _, credentials, _, _ = environment

    approve(environment)

    with pytest.raises(CredentialError):

        credentials.issue_challenge(
            "IOT-001",
            "authentication"
        )


def test_unknown_challenge_rejected(environment):

    _, credentials, _, _ = environment

    result = credentials.verify_challenge(
        "unknown-id",
        b"x" * 64
    )

    assert not result["verified"]

    assert result["reason"] == "unknown_challenge"


def test_authentication_audit_record(environment):

    registry, _, _, _ = environment

    assert enroll(environment)["verified"]

    actions = {
        event["action"]
        for event in registry.audit_history()
    }

    assert "credential_approved" in actions
    assert "challenge_issued" in actions
    assert "device_enrolled" in actions


def test_invalid_public_key_rejected(environment):

    _, credentials, _, _ = environment

    with pytest.raises(ValueError):

        credentials.approve_key(
            "IOT-001",
            b"invalid-public-key"
        )
