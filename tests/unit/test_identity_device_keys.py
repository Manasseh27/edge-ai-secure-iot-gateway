import time

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey
)

from gateway.identity.credentials import (
    PROTOCOL,
    signing_message
)

from gateway.identity.device_keys import (
    provision_key,
    sign_challenge
)


def test_device_key_provisioning(tmp_path):

    report = provision_key(
        tmp_path / "keys",
        "IOT-001"
    )

    assert report["status"] == "generated"

    assert len(report["fingerprint"]) == 64


def test_device_key_preserved(tmp_path):

    root = tmp_path / "keys"

    first = provision_key(root, "IOT-001")

    second = provision_key(root, "IOT-001")

    assert second["status"] == "existing_key_preserved"

    assert first["fingerprint"] == second["fingerprint"]


def test_unique_device_keys(tmp_path):

    root = tmp_path / "keys"

    first = provision_key(root, "IOT-001")

    second = provision_key(root, "IOT-002")

    assert first["fingerprint"] != second["fingerprint"]


def test_private_key_file_permissions(tmp_path):

    root = tmp_path / "keys"

    provision_key(root, "IOT-001")

    private = root / "IOT-001" / "private.key"

    assert private.stat().st_mode & 0o777 == 0o600


def test_actual_device_signing(tmp_path):

    root = tmp_path / "keys"

    report = provision_key(root, "IOT-001")

    now = int(time.time())

    challenge = {
        "protocol": PROTOCOL,
        "device_id": "IOT-001",
        "purpose": "enrollment",
        "credential_fingerprint": report["fingerprint"],
        "issued_at": now,
        "expires_at": now + 60,
        "nonce": "test-challenge"
    }

    signature = sign_challenge(
        root,
        "IOT-001",
        challenge
    )

    public = Ed25519PublicKey.from_public_bytes(
        (root / "IOT-001" / "public.key").read_bytes()
    )

    public.verify(
        signature,
        signing_message(challenge)
    )

    assert len(signature) == 64


def test_wrong_device_context_rejected(tmp_path):

    root = tmp_path / "keys"

    provision_key(root, "IOT-001")

    challenge = {
        "protocol": PROTOCOL,
        "device_id": "IOT-002",
        "purpose": "authentication"
    }

    with pytest.raises(ValueError):

        sign_challenge(
            root,
            "IOT-001",
            challenge
        )


def test_invalid_device_path_rejected(tmp_path):

    with pytest.raises(ValueError):

        provision_key(
            tmp_path / "keys",
            "../invalid"
        )
