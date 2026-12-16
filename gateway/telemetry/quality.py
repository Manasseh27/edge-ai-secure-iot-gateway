from datetime import datetime, timezone


class DataQualityRegistry:

    def __init__(self, connection):

        self.connection = connection

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS capture_quality (
                sensor TEXT NOT NULL,
                session_id TEXT NOT NULL,
                status TEXT NOT NULL,
                reason TEXT NOT NULL,
                registered_at TEXT NOT NULL,
                PRIMARY KEY (sensor, session_id),
                CHECK (
                    status IN (
                        'validated',
                        'rejected',
                        'unverified'
                    )
                )
            )
        """)

        self.connection.commit()

    def register(
        self,
        sensor,
        session_id,
        status,
        reason
    ):

        if not session_id:
            raise ValueError(
                "Capture session ID required"
            )

        if status not in (
            "validated",
            "rejected",
            "unverified"
        ):
            raise ValueError(
                "Unsupported quality status"
            )

        with self.connection:

            self.connection.execute("""
                INSERT INTO capture_quality (
                    sensor,
                    session_id,
                    status,
                    reason,
                    registered_at
                )
                VALUES (?, ?, ?, ?, ?)

                ON CONFLICT(sensor, session_id)
                DO UPDATE SET
                    status = excluded.status,
                    reason = excluded.reason,
                    registered_at = excluded.registered_at
            """, (
                sensor,
                session_id,
                status,
                reason,
                datetime.now(
                    timezone.utc
                ).isoformat()
            ))

    def status(self, sensor, session_id):

        row = self.connection.execute("""
            SELECT status
            FROM capture_quality
            WHERE sensor = ?
            AND session_id = ?
        """, (
            sensor,
            session_id
        )).fetchone()

        return row[0] if row else "unverified"

    def eligible(self, sensor, session_id):

        return self.status(
            sensor,
            session_id
        ) == "validated"
