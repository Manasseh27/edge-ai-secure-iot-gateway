import json


class InferenceStorage:

    def __init__(self, connection):

        self.connection = connection

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS inference_results (

                device_id TEXT NOT NULL,

                window_end TEXT NOT NULL,

                capture_session TEXT NOT NULL,

                model_version TEXT NOT NULL,

                model_manifest_sha256 TEXT NOT NULL,

                inference_status TEXT NOT NULL,

                ensemble_percentile REAL,

                anomaly_detected INTEGER,

                inference_latency_ms REAL NOT NULL,

                evaluated_at TEXT NOT NULL,

                payload TEXT NOT NULL,

                PRIMARY KEY (
                    device_id,
                    window_end,
                    capture_session,
                    model_version,
                    model_manifest_sha256
                )
            );

            CREATE INDEX IF NOT EXISTS
                idx_inference_device_time

            ON inference_results (
                device_id,
                window_end
            );

            CREATE INDEX IF NOT EXISTS
                idx_inference_anomaly_time

            ON inference_results (
                anomaly_detected,
                window_end
            );
        """)

        self.connection.commit()

    def exists(
        self,
        device_id,
        window_end,
        session,
        version,
        manifest_hash
    ):

        row = self.connection.execute("""
            SELECT 1
            FROM inference_results

            WHERE device_id = ?
              AND window_end = ?
              AND capture_session = ?
              AND model_version = ?
              AND model_manifest_sha256 = ?

        """, (
            device_id,
            window_end,
            session,
            version,
            manifest_hash
        )).fetchone()

        return row is not None

    def insert(self, result):

        intelligence = result["intelligence"]

        percentile = None

        anomaly = None

        if intelligence is not None:

            percentile = intelligence["ensemble_percentile"]

            anomaly = int(
                intelligence["anomaly_detected"]
            )

        cursor = self.connection.execute("""
            INSERT INTO inference_results (
                device_id,
                window_end,
                capture_session,
                model_version,
                model_manifest_sha256,
                inference_status,
                ensemble_percentile,
                anomaly_detected,
                inference_latency_ms,
                evaluated_at,
                payload
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT DO NOTHING

        """, (
            result["device_id"],
            result["window_end"],
            result["capture_session"],
            result["model_version"],
            result["model_manifest_sha256"],
            result["inference_status"],
            percentile,
            anomaly,
            result["inference_latency_ms"],
            result["evaluated_at"],
            json.dumps(result, allow_nan=False)
        ))

        return cursor.rowcount == 1
