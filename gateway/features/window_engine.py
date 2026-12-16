import json
import subprocess
import yaml

from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway.features.aggregator import BehavioralAggregator
from gateway.features.schema import FEATURE_SCHEMA_VERSION


ROOT = Path(__file__).resolve().parents[2]


def utc_string(value):

    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def capture_session(sensor):

    unit = f"edge-gateway-{sensor}.service"

    result = subprocess.run(
        [
            "systemctl",
            "is-active",
            "--quiet",
            unit
        ],
        timeout=10
    )

    if result.returncode != 0:
        return None

    session = subprocess.check_output(
        [
            "systemctl",
            "show",
            unit,
            "--property=InvocationID",
            "--value"
        ],
        text=True,
        timeout=10
    ).strip()

    if not session or set(session) == {"0"}:
        return None

    return session


class WindowEngine:

    def __init__(self, store):

        self.store = store
        self.db = store.connection

        config = yaml.safe_load(
            (ROOT / "config/features.yaml").read_text()
        )["feature_engine"]

        self.window_seconds = int(
            config["window_seconds"]
        )

        self.refresh_seconds = int(
            config["refresh_seconds"]
        )

        self.allowed_lateness = int(
            config["allowed_lateness_seconds"]
        )

        self.minimum_observations = int(
            config["minimum_observations"]
        )

        if config["schema_version"] != FEATURE_SCHEMA_VERSION:

            raise ValueError("Feature schema version mismatch")

        if (
            self.window_seconds <= 0
            or self.refresh_seconds <= 0
            or self.allowed_lateness < 0
            or self.minimum_observations <= 0
        ):

            raise ValueError("Invalid feature configuration")

        devices = yaml.safe_load(
            (ROOT / "config/devices.yaml").read_text()
        )["devices"]

        self.device_ids = [
            device["id"] for device in devices
        ]

        if len(set(self.device_ids)) != len(self.device_ids):

            raise ValueError("Duplicate device IDs")

        self.initialize_storage()

    def initialize_storage(self):

        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS feature_vectors (
                device_id TEXT NOT NULL,
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                capture_session TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                quality_status TEXT NOT NULL,
                training_eligible INTEGER NOT NULL,
                payload TEXT NOT NULL,
                generated_at TEXT NOT NULL,

                PRIMARY KEY (
                    device_id,
                    window_end,
                    capture_session,
                    schema_version
                )
            );

            CREATE INDEX IF NOT EXISTS idx_features_device_time
            ON feature_vectors(device_id, window_end);

            CREATE INDEX IF NOT EXISTS idx_features_quality
            ON feature_vectors(quality_status, window_end);
        """)

        self.db.commit()

    def aligned_window_end(self, now=None):

        now = now or datetime.now(timezone.utc)

        timestamp = int(now.timestamp())

        timestamp -= self.allowed_lateness

        timestamp -= timestamp % self.refresh_seconds

        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        )

    def session_validated(self, session):

        row = self.db.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = 'zeek'
              AND session_id = ?
        """, (session,)).fetchone()

        return row is not None and row[0] == "validated"

    def extract(
        self,
        session,
        suricata_session=None,
        window_end=None
    ):

        if not session:

            raise ValueError("Zeek capture session required")

        end = window_end or self.aligned_window_end()

        start = end - timedelta(
            seconds=self.window_seconds
        )

        start_text = utc_string(start)
        end_text = utc_string(end)

        engines = {

            device_id: BehavioralAggregator(
                device_id=device_id,
                window_start=start_text,
                window_end=end_text,
                window_seconds=self.window_seconds,
                capture_session=session
            )

            for device_id in self.device_ids
        }

        # Read a consistent database snapshot.

        self.db.execute("BEGIN")

        try:

            validated = self.session_validated(session)

            first = self.db.execute("""
                SELECT MIN(timestamp)
                FROM traffic_deltas
                WHERE session_id = ?
            """, (session,)).fetchone()[0]

            deltas = self.db.execute("""
                SELECT payload
                FROM traffic_deltas
                WHERE session_id = ?
                  AND timestamp >= ?
                  AND timestamp < ?
                ORDER BY timestamp
            """, (
                session,
                start_text,
                end_text
            )).fetchall()

            events = self.db.execute("""
                SELECT payload
                FROM events
                WHERE timestamp >= ?
                  AND timestamp < ?
                  AND (
                      (
                          sensor = 'zeek'
                          AND session_id = ?
                      )
                      OR
                      (
                          sensor = 'suricata'
                          AND session_id = ?
                          AND event_type = 'alert'
                      )
                  )
                ORDER BY timestamp
            """, (
                start_text,
                end_text,
                session,
                suricata_session
            )).fetchall()

        finally:

            self.db.rollback()

        for row in deltas:

            delta = json.loads(row["payload"])

            devices = {
                delta.get("source_device"),
                delta.get("destination_device")
            }

            for device_id in devices:

                if device_id in engines:

                    engines[device_id].add_traffic(delta)

        for row in events:

            event = json.loads(row["payload"])

            source = event.get("source") or {}
            destination = event.get("destination") or {}

            devices = {
                source.get("device_id"),
                destination.get("device_id")
            }

            for device_id in devices:

                if device_id in engines:

                    engines[device_id].add_event(event)

        # This establishes elapsed history, not proof of
        # uninterrupted capture or complete packet coverage.

        complete_window = (
            first is not None
            and first <= start_text
        )

        vectors = [

            engine.finalize(
                complete_window=complete_window,
                validated_session=validated,
                minimum_observations=self.minimum_observations
            )

            for engine in engines.values()
        ]

        return vectors

    def persist(self, vectors):

        generated_at = utc_string(
            datetime.now(timezone.utc)
        )

        rows = [

            (
                vector.device_id,
                vector.window_start,
                vector.window_end,
                vector.capture_session,
                vector.schema_version,
                vector.quality_status,
                int(vector.training_eligible),
                json.dumps(
                    vector.to_dict(),
                    allow_nan=False
                ),
                generated_at
            )

            for vector in vectors
        ]

        with self.db:

            self.db.executemany("""
                INSERT INTO feature_vectors (
                    device_id,
                    window_start,
                    window_end,
                    capture_session,
                    schema_version,
                    quality_status,
                    training_eligible,
                    payload,
                    generated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT (
                    device_id,
                    window_end,
                    capture_session,
                    schema_version
                )
                DO UPDATE SET
                    quality_status = excluded.quality_status,
                    training_eligible = excluded.training_eligible,
                    payload = excluded.payload,
                    generated_at = excluded.generated_at
            """, rows)

        return len(rows)
