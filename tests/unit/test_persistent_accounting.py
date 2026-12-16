import pytest

from gateway.telemetry.storage import TelemetryStore
from gateway.telemetry.normalizer import TelemetryNormalizer

from gateway.features.persistent_accounting import (
    PersistentAccounting
)


@pytest.fixture
def store(tmp_path):

    database = TelemetryStore(
        tmp_path / "telemetry.db"
    )

    yield database

    database.close()


def make_event(
    packets,
    timestamp,
    stream="iot_flow_stats",
    session="validated-session",
    uid="flow-1"
):

    return TelemetryNormalizer().normalize(
        "zeek",
        stream,
        session,
        {
            "ts": timestamp,
            "uid": uid,
            "id.orig_h": "10.10.10.11",
            "id.resp_h": "10.10.10.15",
            "proto": "udp",
            "orig_pkts": packets,
            "resp_pkts": 0,
            "orig_ip_bytes": packets * 100,
            "resp_ip_bytes": 0
        }
    )


def validated_engine(store):

    engine = PersistentAccounting(store)

    engine.quality.register(
        "zeek",
        "validated-session",
        "validated",
        "Test fixture"
    )

    return engine


def insert(store, *events):

    with store.connection:

        for event in events:

            store.insert_event(event)


def total_packets(store):

    return store.connection.execute("""
        SELECT COALESCE(SUM(orig_pkts), 0)
        FROM traffic_deltas
    """).fetchone()[0]


def test_persistent_increment(store):

    engine = validated_engine(store)

    insert(
        store,
        make_event(30, 1000),
        make_event(70, 1005)
    )

    assert engine.process_batch() == (2, 2)

    assert total_packets(store) == 40


def test_restart_restores_flow_state(store):

    engine = validated_engine(store)

    insert(store, make_event(30, 1000))

    engine.process_batch()

    restarted = PersistentAccounting(store)

    insert(store, make_event(70, 1005))

    restarted.process_batch()

    assert total_packets(store) == 40


def test_final_only_connection(store):

    engine = validated_engine(store)

    insert(
        store,
        make_event(
            12,
            1000,
            stream="conn"
        )
    )

    engine.process_batch()

    assert total_packets(store) == 12


def test_final_connection_reconciliation(store):

    engine = validated_engine(store)

    insert(
        store,
        make_event(30, 1000),
        make_event(70, 1005),
        make_event(90, 1010, stream="conn")
    )

    engine.process_batch()

    assert total_packets(store) == 60


def test_unverified_session_excluded(store):

    engine = validated_engine(store)

    insert(
        store,
        make_event(
            100,
            1000,
            session="unverified-session"
        )
    )

    engine.process_batch()

    assert total_packets(store) == 0


def test_rejected_session_excluded(store):

    engine = validated_engine(store)

    engine.quality.register(
        "zeek",
        "bad-session",
        "rejected",
        "Invalid counters"
    )

    insert(
        store,
        make_event(
            100,
            1000,
            stream="conn",
            session="bad-session"
        )
    )

    engine.process_batch()

    assert total_packets(store) == 0


def test_checkpoint_prevents_reprocessing(store):

    engine = validated_engine(store)

    insert(
        store,
        make_event(30, 1000),
        make_event(70, 1005)
    )

    engine.process_batch()

    assert engine.process_batch() == (0, 0)

    assert total_packets(store) == 40


def test_duplicate_event_not_counted(store):

    engine = validated_engine(store)

    event = make_event(
        12,
        1000,
        stream="conn"
    )

    with store.connection:

        assert engine.process_event(event)

        assert not engine.process_event(event)

    assert total_packets(store) == 12


def test_transaction_rollback(store, monkeypatch):

    engine = validated_engine(store)

    insert(store, make_event(30, 1000))

    original = engine.process_event

    def fail_after_insert(event):

        original(event)

        raise RuntimeError("Simulated failure")

    monkeypatch.setattr(
        engine,
        "process_event",
        fail_after_insert
    )

    with pytest.raises(RuntimeError):

        engine.process_batch()

    assert store.connection.execute(
        "SELECT COUNT(*) FROM traffic_deltas"
    ).fetchone()[0] == 0

    assert store.connection.execute(
        "SELECT COUNT(*) FROM flow_states"
    ).fetchone()[0] == 0

    assert store.connection.execute("""
        SELECT last_rowid
        FROM accounting_checkpoint
        WHERE id = 1
    """).fetchone()[0] == 0
