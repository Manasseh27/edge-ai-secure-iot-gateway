import argparse
import json
import os
import sqlite3

from contextlib import closing
from pathlib import Path

from gateway.telemetry.registry import DeviceRegistry

from gateway.identity.registry import (
    DEFAULT_IDENTITY_DATABASE,
    IdentityStore,
    InventoryDriftError,
    private_connection
)


def main():

    parser = argparse.ArgumentParser(
        description="Edge Gateway Security Identity Management"
    )

    parser.add_argument(
        "action",
        choices=("sync", "list", "audit")
    )

    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_IDENTITY_DATABASE
    )

    parser.add_argument(
        "--config",
        type=Path
    )

    args = parser.parse_args()

    readonly = args.action != "sync"

    try:

        with closing(
            private_connection(
                args.database,
                readonly=readonly
            )
        ) as connection:

            store = IdentityStore(
                connection,
                initialize=not readonly
            )

            if args.action == "sync":

                inventory = DeviceRegistry(
                    args.config
                )

                result = store.sync_inventory(
                    inventory.all_devices(),
                    actor=f"local-uid:{os.getuid()}"
                )

                report = {
                    "database": str(args.database),
                    **result,
                    "total_identities": len(
                        store.all_devices()
                    ),
                    "automatic_trust_granted": False
                }

            elif args.action == "list":

                identities = store.all_devices()

                report = {
                    "total_identities": len(identities),
                    "identities": identities
                }

            else:

                report = {
                    "audit_history": store.audit_history()
                }

    except (
        OSError,
        sqlite3.Error,
        ValueError,
        InventoryDriftError,
        KeyError
    ) as error:

        print(f"[ERROR] {error}")

        return 1

    print(json.dumps(
        report,
        indent=2,
        allow_nan=False
    ))

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
