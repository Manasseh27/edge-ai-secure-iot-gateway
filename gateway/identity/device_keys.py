import argparse
import json
import os
import stat
import sys
import time

from pathlib import Path

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from gateway.identity.registry import DEVICE_ID_PATTERN

from gateway.identity.credentials import (
    PROTOCOL,
    signing_message,
    key_fingerprint
)


DEFAULT_KEY_ROOT = (
    Path.home()
    / ".local/share/edge-ai-secure-iot-gateway/device-keys"
)


def ensure_private_directory(directory):

    directory.mkdir(
        parents=True,
        mode=0o700,
        exist_ok=True
    )

    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):

        raise PermissionError(
            f"Unsafe key directory: {directory}"
        )


def device_directory(root, device_id):

    if not DEVICE_ID_PATTERN.fullmatch(device_id):

        raise ValueError("Invalid device identifier")

    root = Path(root)

    ensure_private_directory(root)

    directory = root / device_id

    ensure_private_directory(directory)

    return directory


def exclusive_write(path, content):

    descriptor = os.open(
        path,
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | os.O_NOFOLLOW,
        0o600
    )

    with os.fdopen(descriptor, "wb") as destination:

        destination.write(content)
        destination.flush()

        os.fsync(destination.fileno())


def load_private_key(path):

    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):

        raise PermissionError("Unsafe private key file")

    return Ed25519PrivateKey.from_private_bytes(
        path.read_bytes()
    )


def public_bytes(private):

    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


def provision_key(root, device_id):

    directory = device_directory(root, device_id)

    private_path = directory / "private.key"

    public_path = directory / "public.key"

    if private_path.exists():

        private = load_private_key(private_path)

        status = "existing_key_preserved"

    else:

        if public_path.exists():

            raise RuntimeError(
                "Existing public key without private key"
            )

        private = Ed25519PrivateKey.generate()

        exclusive_write(
            private_path,

            private.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()
            )
        )

        status = "generated"

    public = public_bytes(private)

    if public_path.exists():

        if public_path.read_bytes() != public:

            raise RuntimeError(
                "Public and private keys do not match"
            )

    else:

        exclusive_write(public_path, public)

    return {
        "device_id": device_id,
        "status": status,
        "public_key_path": str(public_path),
        "fingerprint": key_fingerprint(public)
    }


def sign_challenge(root, device_id, payload):

    if (
        payload.get("protocol") != PROTOCOL

        or payload.get("device_id") != device_id

        or payload.get("purpose") not in (
            "enrollment",
            "authentication"
        )
    ):

        raise ValueError("Invalid challenge context")

    now = int(time.time())

    issued = payload["issued_at"]
    expires = payload["expires_at"]

    if not issued <= now < expires:

        raise ValueError("Challenge is outside its validity period")

    directory = device_directory(root, device_id)

    private = load_private_key(
        directory / "private.key"
    )

    fingerprint = key_fingerprint(
        public_bytes(private)
    )

    if payload["credential_fingerprint"] != fingerprint:

        raise ValueError("Challenge credential mismatch")

    return private.sign(
        signing_message(payload)
    )


def main():

    parser = argparse.ArgumentParser(
        description="Lab device cryptographic key management"
    )

    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_KEY_ROOT
    )

    actions = parser.add_subparsers(
        dest="action",
        required=True
    )

    generate = actions.add_parser("generate")

    generate.add_argument("device_id")

    sign = actions.add_parser("sign")

    sign.add_argument("device_id")

    sign.add_argument(
        "--challenge",
        required=True,
        type=Path
    )

    args = parser.parse_args()

    try:

        if args.action == "generate":

            report = provision_key(
                args.root,
                args.device_id
            )

            print(json.dumps(report, indent=2))

        else:

            payload = json.loads(
                args.challenge.read_text()
            )

            signature = sign_challenge(
                args.root,
                args.device_id,
                payload
            )

            sys.stdout.buffer.write(signature)

    except (
        OSError,
        ValueError,
        KeyError,
        RuntimeError
    ) as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr
        )

        return 1

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
