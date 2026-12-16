import json


class RiskStorage:

    def __init__(self, connection):

        self.connection = connection

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS risk_results (

                device_id TEXT NOT NULL,

                capture_session TEXT NOT NULL,

                window_end TEXT NOT NULL,

                model_version TEXT NOT NULL,

                model_manifest_sha256 TEXT NOT NULL,

                policy_version TEXT NOT NULL,

                risk_score REAL,

                risk_level TEXT NOT NULL,

                assessment_status TEXT NOT NULL,

                containment_candidate INTEGER NOT NULL,

                evaluated_at TEXT NOT NULL,

                payload TEXT NOT NULL,

                PRIMARY KEY (
                    device_id,
                    capture_session,
                    window_end,
                    model_version,
                    model_manifest_sha256,
                    policy_version
                )
            );

            CREATE INDEX IF NOT EXISTS
                idx_risk_device_time

            ON risk_results (
                device_id,
                window_end
            );

            CREATE INDEX IF NOT EXISTS
                idx_risk_level_time

            ON risk_results (
                risk_level,
                window_end
            );
        """)

        self.connection.commit()

    def insert(self, result):

        cursor = self.connection.execute("""
            INSERT INTO risk_results (
                device_id,
                capture_session,
                window_end,
                model_version,
                model_manifest_sha256,
                policy_version,
                risk_score,
                risk_level,
                assessment_status,
                containment_candidate,
                evaluated_at,
                payload
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT DO NOTHING

        """, (
            result["device_id"],
            result["capture_session"],
            result["window_end"],
            result["model_version"],
            result["model_manifest_sha256"],
            result["policy_version"],
            result["risk_score"],
            result["risk_level"],
            result["assessment_status"],
            int(result["containment_candidate"]),
            result["evaluated_at"],
            json.dumps(result, allow_nan=False)
        ))

        return cursor.rowcount == 1
