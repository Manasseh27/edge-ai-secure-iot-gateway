
from gateway.features.reconciliation import (
    reconcile_completed_flow
)

import json

from dataclasses import asdict

from gateway.features.accounting import (
    FlowAccounting,
    FlowState,
    COUNTERS
)

from gateway.telemetry.schema import (
    TelemetryEvent,
    Endpoint
)

from gateway.telemetry.quality import (
    DataQualityRegistry
)


class PersistentAccounting:

    def __init__(self, store):

        self.store = store
        self.connection = store.connection

        self.quality = DataQualityRegistry(
            self.connection
        )

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS flow_states (
                session_id TEXT NOT NULL,
                flow_id TEXT NOT NULL,
                state_json TEXT NOT NULL,
                PRIMARY KEY (session_id, flow_id)
            );

            CREATE TABLE IF NOT EXISTS traffic_deltas (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                flow_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                source_device TEXT,
                destination_device TEXT,
                protocol TEXT,
                orig_pkts INTEGER NOT NULL,
                resp_pkts INTEGER NOT NULL,
                orig_ip_bytes INTEGER NOT NULL,
                resp_ip_bytes INTEGER NOT NULL,
                payload TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_delta_time
            ON traffic_deltas(timestamp);

            CREATE INDEX IF NOT EXISTS idx_delta_source
            ON traffic_deltas(source_device, timestamp);

            CREATE INDEX IF NOT EXISTS idx_delta_destination
            ON traffic_deltas(destination_device, timestamp);

            
            CREATE INDEX IF NOT EXISTS
                idx_traffic_delta_session_flow
            ON traffic_deltas(session_id, flow_id);

CREATE TABLE IF NOT EXISTS accounting_checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_rowid INTEGER NOT NULL
            );

            INSERT OR IGNORE INTO accounting_checkpoint
            VALUES (1, 0);
        """)

        self.connection.commit()

    def restore_event(self, payload):

        data = json.loads(payload)

        data["source"] = Endpoint(
            **data["source"]
        )

        data["destination"] = Endpoint(
            **data["destination"]
        )

        return TelemetryEvent(**data)

    def load_state(self, session_id, flow_id):

        row = self.connection.execute("""
            SELECT state_json
            FROM flow_states
            WHERE session_id = ?
            AND flow_id = ?
        """, (
            session_id,
            flow_id
        )).fetchone()

        if row is None:
            return None

        return FlowState(
            **json.loads(row[0])
        )

    def save_state(
        self,
        session_id,
        flow_id,
        state
    ):

        self.connection.execute("""
            INSERT INTO flow_states (
                session_id,
                flow_id,
                state_json
            )
            VALUES (?, ?, ?)

            ON CONFLICT(session_id, flow_id)
            DO UPDATE SET
                state_json = excluded.state_json
        """, (
            session_id,
            flow_id,
            json.dumps(asdict(state))
        ))


    def accounted_counters(self, session_id, flow_id):

        row = self.connection.execute("""
            SELECT
                COALESCE(SUM(orig_pkts), 0),
                COALESCE(SUM(resp_pkts), 0),
                COALESCE(SUM(orig_ip_bytes), 0),
                COALESCE(SUM(resp_ip_bytes), 0)
            FROM traffic_deltas
            WHERE session_id = ?
              AND flow_id = ?
        """, (
            session_id,
            flow_id
        )).fetchone()

        return dict(zip(COUNTERS, row))

    def process_event(self, event):

        if event.sensor != "zeek":
            return False

        if event.event_type not in (
            "flow_update",
            "flow_end"
        ):
            return False

        if not event.flow_id:
            return False

        if not self.quality.eligible(
            event.sensor,
            event.session_id
        ):
            return False

        existing = self.connection.execute("""
            SELECT 1 FROM traffic_deltas
            WHERE event_id = ?
        """, (
            event.event_id,
        )).fetchone()

        if existing:
            return False

        engine = FlowAccounting()

        key = (
            event.session_id,
            event.flow_id
        )

        state = self.load_state(*key)

        if state is not None:

            engine.flows[key] = state

        result = engine.process(event)

        if result is None:
            return False

        # A final-only connection has no periodic baseline.
        # Account for its observed cumulative totals.
        if state is None and result.closed:

            for name in COUNTERS:

                value = event.metrics.get(name)

                if type(value) is int and value >= 0:

                    setattr(result, name, value)

            result.baseline = False

        if result.closed:

            previously_accounted = self.accounted_counters(
                event.session_id,
                event.flow_id
            )

            reconcile_completed_flow(
                event,
                result,
                previously_accounted
            )

        self.save_state(
            *key,
            engine.flows[key]
        )

        self.connection.execute("""
            INSERT INTO traffic_deltas (
                event_id,
                session_id,
                flow_id,
                timestamp,
                source_device,
                destination_device,
                protocol,
                orig_pkts,
                resp_pkts,
                orig_ip_bytes,
                resp_ip_bytes,
                payload
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            result.event_id,
            result.session_id,
            result.flow_id,
            result.timestamp,
            result.source_device,
            result.destination_device,
            result.protocol,
            result.orig_pkts,
            result.resp_pkts,
            result.orig_ip_bytes,
            result.resp_ip_bytes,
            json.dumps(asdict(result))
        ))

        return True

    def process_batch(self, limit=500):

        checkpoint = self.connection.execute("""
            SELECT last_rowid
            FROM accounting_checkpoint
            WHERE id = 1
        """).fetchone()[0]

        rows = self.connection.execute("""
            SELECT rowid, payload
            FROM events
            WHERE rowid > ?
            ORDER BY rowid
            LIMIT ?
        """, (
            checkpoint,
            limit
        )).fetchall()

        inserted = 0

        with self.connection:

            for row in rows:

                event = self.restore_event(
                    row["payload"]
                )

                if self.process_event(event):

                    inserted += 1

                checkpoint = row["rowid"]

            self.connection.execute("""
                UPDATE accounting_checkpoint
                SET last_rowid = ?
                WHERE id = 1
            """, (
                checkpoint,
            ))

        return len(rows), inserted
