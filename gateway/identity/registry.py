import hashlib
import json
import os
import re
import sqlite3
import stat

from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

DEFAULT_IDENTITY_DATABASE = (
    ROOT / "runtime/identity/identity.db"
)

DEVICE_ID_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
)


class InventoryDriftError(RuntimeError):
    pass


def utc_now():

    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def canonical_json(value):

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    )


def inventory_fingerprint(device):

    return hashlib.sha256(
        canonical_json(device).encode("utf-8")
    ).hexdigest()


def normalize_device(device):

    device_id = device["id"]

    if (
        not isinstance(device_id, str)
        or not DEVICE_ID_PATTERN.fullmatch(device_id)
    ):

        raise ValueError("Invalid device identifier")

    name = device["name"]
    device_type = device["type"]

    for value in (name, device_type):

        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 128
        ):

            raise ValueError(
                "Invalid device inventory metadata"
            )

    return {
        "device_id": device_id,
        "ip_address": str(ip_address(device["ip"])),
        "device_name": name.strip(),
        "device_type": device_type.strip()
    }


def private_connection(database, readonly=False):

    path = Path(database).absolute()

    directory = path.parent

    if not readonly:

        directory.mkdir(
            parents=True,
            mode=0o700,
            exist_ok=True
        )

    directory_info = directory.lstat()

    if (
        not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != os.getuid()
        or directory_info.st_mode & 0o077
    ):

        raise PermissionError(
            "Identity database directory must be private "
            "and owned by the invoking user"
        )

    if not readonly:

        try:

            descriptor = os.open(
                path,
                os.O_CREAT
                | os.O_EXCL
                | os.O_WRONLY
                | os.O_NOFOLLOW,
                0o600
            )

        except FileExistsError:

            pass

        else:

            os.close(descriptor)

    information = path.lstat()

    if (
        not stat.S_ISREG(information.st_mode)
        or information.st_uid != os.getuid()
        or information.st_mode & 0o077
    ):

        raise PermissionError(
            "Identity database must be a private regular file"
        )

    mode = "ro" if readonly else "rw"

    connection = sqlite3.connect(
        path.as_uri() + f"?mode={mode}",
        uri=True,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")

    if readonly:

        connection.execute("PRAGMA query_only = ON")

    else:

        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = FULL")

    return connection


class IdentityStore:

    def __init__(self, connection, initialize=True):

        self.connection = connection

        self.connection.row_factory = sqlite3.Row

        self.connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        if initialize:
            self.initialize()

    def initialize(self):

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS device_identities (

                device_id TEXT PRIMARY KEY,

                ip_address TEXT NOT NULL UNIQUE,

                device_name TEXT NOT NULL,

                device_type TEXT NOT NULL,

                inventory_fingerprint TEXT NOT NULL,

                identity_state TEXT NOT NULL CHECK (
                    identity_state IN (
                        'registered',
                        'enrolled',
                        'revoked'
                    )
                ),

                revision INTEGER NOT NULL DEFAULT 1
                    CHECK (revision >= 1),

                registered_at TEXT NOT NULL,

                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS identity_audit_log (

                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,

                device_id TEXT NOT NULL,

                action TEXT NOT NULL,

                actor TEXT NOT NULL,

                metadata TEXT NOT NULL,

                created_at TEXT NOT NULL,

                FOREIGN KEY (device_id)
                    REFERENCES device_identities(device_id)
            );

            CREATE INDEX IF NOT EXISTS
                idx_identity_state

            ON device_identities(identity_state);

            CREATE INDEX IF NOT EXISTS
                idx_identity_audit_device

            ON identity_audit_log(device_id, audit_id);

            CREATE TRIGGER IF NOT EXISTS
                prevent_identity_audit_update

            BEFORE UPDATE ON identity_audit_log

            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Identity audit records are append-only'
                );
            END;

            CREATE TRIGGER IF NOT EXISTS
                prevent_identity_audit_delete

            BEFORE DELETE ON identity_audit_log

            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Identity audit records are append-only'
                );
            END;
        """)

        self.connection.commit()

    def sync_inventory(self, devices, actor):

        if not isinstance(actor, str) or not actor.strip():

            raise ValueError("Registration actor required")

        normalized = [
            normalize_device(device)
            for device in devices
        ]

        if not normalized:

            raise ValueError("Device inventory is empty")

        identifiers = [
            device["device_id"]
            for device in normalized
        ]

        addresses = [
            device["ip_address"]
            for device in normalized
        ]

        if len(set(identifiers)) != len(identifiers):

            raise ValueError("Duplicate device identity")

        if len(set(addresses)) != len(addresses):

            raise ValueError("Duplicate device address")

        if self.connection.in_transaction:

            raise RuntimeError(
                "Unexpected active identity transaction"
            )

        result = {
            "registered": 0,
            "unchanged": 0
        }

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            existing_rows = self.connection.execute("""
                SELECT *
                FROM device_identities
            """).fetchall()

            existing = {
                row["device_id"]: row
                for row in existing_rows
            }

            removed = set(existing) - set(identifiers)

            if removed:

                raise InventoryDriftError(
                    "Configured inventory removed registered "
                    f"identities: {sorted(removed)}"
                )

            for device in normalized:

                device_id = device["device_id"]

                digest = inventory_fingerprint(device)

                previous = existing.get(device_id)

                if previous is not None:

                    if (
                        previous["inventory_fingerprint"]
                        != digest
                    ):

                        raise InventoryDriftError(
                            f"Inventory drift detected: {device_id}"
                        )

                    result["unchanged"] += 1

                    continue

                current_time = utc_now()

                self.connection.execute("""
                    INSERT INTO device_identities (
                        device_id,
                        ip_address,
                        device_name,
                        device_type,
                        inventory_fingerprint,
                        identity_state,
                        registered_at,
                        updated_at
                    )

                    VALUES (?, ?, ?, ?, ?, 'registered', ?, ?)
                """, (
                    device_id,
                    device["ip_address"],
                    device["device_name"],
                    device["device_type"],
                    digest,
                    current_time,
                    current_time
                ))

                self.connection.execute("""
                    INSERT INTO identity_audit_log (
                        device_id,
                        action,
                        actor,
                        metadata,
                        created_at
                    )

                    VALUES (?, 'registered', ?, ?, ?)
                """, (
                    device_id,
                    actor.strip(),
                    canonical_json({
                        "inventory": device,
                        "fingerprint": digest
                    }),
                    current_time
                ))

                result["registered"] += 1

        return result

    def resolve(self, device_id):

        row = self.connection.execute("""
            SELECT *
            FROM device_identities
            WHERE device_id = ?
        """, (device_id,)).fetchone()

        return dict(row) if row else None

    def resolve_address(self, address):

        normalized = str(ip_address(address))

        row = self.connection.execute("""
            SELECT *
            FROM device_identities
            WHERE ip_address = ?
        """, (normalized,)).fetchone()

        return dict(row) if row else None

    def all_devices(self):

        rows = self.connection.execute("""
            SELECT *
            FROM device_identities
            ORDER BY device_id
        """).fetchall()

        return [dict(row) for row in rows]

    def audit_history(self, limit=50):

        if type(limit) is not int or not 1 <= limit <= 500:

            raise ValueError("Invalid audit history limit")

        rows = self.connection.execute("""
            SELECT *
            FROM identity_audit_log
            ORDER BY audit_id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        result = []

        for row in rows:

            entry = dict(row)

            entry["metadata"] = json.loads(
                entry["metadata"]
            )

            result.append(entry)

        return result
