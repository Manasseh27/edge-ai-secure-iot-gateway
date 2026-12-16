import sqlite3

from pathlib import Path
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DATABASE = (
    ROOT / "database/telemetry/data/telemetry.db"
)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class TelemetryStore:

    def __init__(self, database_path=None):

        self.path = Path(
            database_path or DEFAULT_DATABASE
        )

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.connection = sqlite3.connect(
            self.path,
            timeout=30
        )

        self.connection.row_factory = sqlite3.Row

        self.connection.execute(
            "PRAGMA journal_mode=WAL"
        )

        self.connection.execute(
            "PRAGMA synchronous=FULL"
        )

        self.connection.execute(
            "PRAGMA busy_timeout=30000"
        )

        self.initialize()

    def initialize(self):

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                sensor TEXT NOT NULL,
                stream TEXT NOT NULL,
                event_type TEXT NOT NULL,
                flow_id TEXT,
                source_device TEXT,
                destination_device TEXT,
                protocol TEXT,
                payload TEXT NOT NULL,
                ingested_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_time
            ON events(timestamp);

            CREATE INDEX IF NOT EXISTS idx_events_type
            ON events(event_type, timestamp);

            CREATE INDEX IF NOT EXISTS idx_events_source
            ON events(source_device, timestamp);

            CREATE INDEX IF NOT EXISTS idx_events_destination
            ON events(destination_device, timestamp);

            CREATE INDEX IF NOT EXISTS idx_events_flow
            ON events(sensor, session_id, flow_id);

            CREATE TABLE IF NOT EXISTS checkpoints (
                source_key TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                file_device INTEGER NOT NULL,
                inode INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ingestion_errors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_key TEXT NOT NULL,
                file_offset INTEGER NOT NULL,
                error TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        self.connection.commit()

    def checkpoint(self, source_key):

        return self.connection.execute(
            """
            SELECT * FROM checkpoints
            WHERE source_key = ?
            """,
            (source_key,)
        ).fetchone()

    def update_checkpoint(
        self,
        source_key,
        session_id,
        file_device,
        inode,
        offset
    ):

        self.connection.execute(
            """
            INSERT INTO checkpoints (
                source_key,
                session_id,
                file_device,
                inode,
                offset,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(source_key) DO UPDATE SET
                session_id = excluded.session_id,
                file_device = excluded.file_device,
                inode = excluded.inode,
                offset = excluded.offset,
                updated_at = excluded.updated_at
            """,
            (
                source_key,
                session_id,
                file_device,
                inode,
                offset,
                utc_now()
            )
        )

    def insert_event(self, event):

        result = self.connection.execute(
            """
            INSERT INTO events (
                event_id,
                session_id,
                timestamp,
                sensor,
                stream,
                event_type,
                flow_id,
                source_device,
                destination_device,
                protocol,
                payload,
                ingested_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO NOTHING
            """,
            (
                event.event_id,
                event.session_id,
                event.timestamp,
                event.sensor,
                event.stream,
                event.event_type,
                event.flow_id,
                event.source.device_id,
                event.destination.device_id,
                event.protocol,
                event.to_json(),
                utc_now()
            )
        )

        return result.rowcount == 1

    def record_error(
        self,
        source_key,
        offset,
        error
    ):

        self.connection.execute(
            """
            INSERT INTO ingestion_errors (
                source_key,
                file_offset,
                error,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                source_key,
                offset,
                str(error)[:500],
                utc_now()
            )
        )

    def count_events(self):

        return self.connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

    def summary(self):

        return self.connection.execute(
            """
            SELECT sensor, event_type, COUNT(*) AS count
            FROM events
            GROUP BY sensor, event_type
            ORDER BY sensor, event_type
            """
        ).fetchall()

    def close(self):
        self.connection.close()
