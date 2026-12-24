import argparse
import json
import os
import sqlite3
import sys

from contextlib import closing
from pathlib import Path

from gateway.identity.registry import (
    DEFAULT_IDENTITY_DATABASE,
    private_connection
)

from gateway.identity.credentials import (
    CredentialStore,
    CredentialError
)


def credential_status(connection):

    rows = connection.execute("""
        SELECT i.device_id,
               i.device_name,
               i.identity_state,
               i.revision,
               c.fingerprint AS credential_fingerprint,
               c.credential_state,
               c.approved_at,
               c.enrolled_at,
               c.last_verified_at

        FROM device_identities i

        LEFT JOIN device_credentials c
          ON i.device_id = c.device_id

        ORDER BY i.device_id
    """).fetchall()

    identities = [dict(row) for row in rows]

    return {
        "total_devices": len(identities),

        "enrolled_devices": sum(
            item["identity_state"] == "enrolled"
            for item in identities
        ),

        "network_authorization_granted": False,

        "credentials": identities
    }


def main():

    parser = argparse.ArgumentParser(
        description="Gateway credential administration"
    )

    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_IDENTITY_DATABASE
    )

    actions = parser.add_subparsers(
        dest="action",
        required=True
    )

    approve = actions.add_parser("approve")

    approve.add_argument("device_id")

    approve.add_argument(
        "--public-key",
        required=True,
        type=Path
    )

    issue = actions.add_parser("issue")

    issue.add_argument("device_id")

    issue.add_argument(
        "--purpose",
        choices=(
            "enrollment",
            "authentication"
        ),
        required=True
    )

    verify = actions.add_parser("verify")

    verify.add_argument(
        "--challenge",
        required=True,
        type=Path
    )

    verify.add_argument(
        "--signature",
        required=True,
        type=Path
    )

    actions.add_parser("status")

    args = parser.parse_args()

    try:

        with closing(
            private_connection(
                args.database,
                readonly=args.action == "status"
            )
        ) as connection:

            if args.action == "status":

                result = credential_status(connection)

            else:

                store = CredentialStore(
                    connection,
                    actor=f"local-uid:{os.getuid()}"
                )

                if args.action == "approve":

                    result = store.approve_key(
                        args.device_id,
                        args.public_key.read_bytes()
                    )

                elif args.action == "issue":

                    result = store.issue_challenge(
                        args.device_id,
                        args.purpose
                    )

                else:

                    challenge = json.loads(
                        args.challenge.read_text()
                    )

                    result = store.verify_challenge(
                        challenge["challenge_id"],
                        args.signature.read_bytes()
                    )

    except (
        OSError,
        sqlite3.Error,
        ValueError,
        KeyError,
        CredentialError
    ) as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr
        )

        return 1

    print(json.dumps(
        result,
        indent=2,
        allow_nan=False
    ))

    if args.action == "verify":

        return 0 if result["verified"] else 1

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
