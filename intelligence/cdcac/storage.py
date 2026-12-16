import json


class CorrelationStorage:

    def __init__(self, connection):

        self.connection = connection

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS cdcac_snapshots (

                snapshot_id TEXT PRIMARY KEY,

                capture_session TEXT NOT NULL,

                suricata_session TEXT NOT NULL,

                algorithm_version TEXT NOT NULL,

                generated_at TEXT NOT NULL,

                status TEXT NOT NULL,

                node_count INTEGER NOT NULL,

                edge_count INTEGER NOT NULL,

                chain_count INTEGER NOT NULL,

                alert_candidate_count INTEGER NOT NULL,

                maximum_propagation_score REAL,

                payload TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS
                idx_cdcac_session_time

            ON cdcac_snapshots (
                capture_session,
                generated_at
            );

            CREATE INDEX IF NOT EXISTS
                idx_cdcac_alert_time

            ON cdcac_snapshots (
                alert_candidate_count,
                generated_at
            );
        """)

        self.connection.commit()

    def insert(self, snapshot):

        cursor = self.connection.execute("""
            INSERT INTO cdcac_snapshots (
                snapshot_id,
                capture_session,
                suricata_session,
                algorithm_version,
                generated_at,
                status,
                node_count,
                edge_count,
                chain_count,
                alert_candidate_count,
                maximum_propagation_score,
                payload
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT DO NOTHING
        """, (
            snapshot["snapshot_id"],
            snapshot["capture_session"],
            snapshot["suricata_session"],
            snapshot["algorithm_version"],
            snapshot["generated_at"],
            snapshot["status"],
            snapshot["node_count"],
            snapshot["edge_count"],
            snapshot["chain_count"],
            snapshot["alert_candidate_count"],
            snapshot["maximum_propagation_score"],
            json.dumps(snapshot, allow_nan=False)
        ))

        return cursor.rowcount == 1
