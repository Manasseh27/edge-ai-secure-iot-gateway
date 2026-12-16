import json

import pytest

from gateway.telemetry.storage import TelemetryStore
from gateway.telemetry.ingestion import IngestionEngine
from gateway.telemetry.normalizer import TelemetryNormalizer


def record(timestamp=1760000000.0):

    return {
        "ts": timestamp,
        "uid": "C123",
        "id.orig_h": "10.10.10.11",
        "id.resp_h": "10.10.10.15",
        "proto": "udp",
        "orig_pkts": 20
    }


def append_record(path, data):

    with path.open("ab") as output:

        output.write(
            json.dumps(data).encode() + b"\n"
        )


@pytest.fixture
def store(tmp_path):

    database = TelemetryStore(
        tmp_path / "telemetry.db"
    )

    yield database

    database.close()


def test_persistent_deduplication(store):

    event = TelemetryNormalizer().normalize(
        "zeek", "conn", "session-1", record()
    )

    with store.connection:

        assert store.insert_event(event)
        assert not store.insert_event(event)

    assert store.count_events() == 1


def test_checkpoint_recovery(store, tmp_path):

    path = tmp_path / "conn.log"

    append_record(path, record())

    engine = IngestionEngine(
        store, start_at_end=False
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 1

    append_record(
        path, record(1760000001.0)
    )

    restarted = IngestionEngine(
        store, start_at_end=False
    )

    restarted.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 2


def test_incomplete_record(store, tmp_path):

    path = tmp_path / "conn.log"

    payload = json.dumps(record()).encode()

    path.write_bytes(payload[:20])

    engine = IngestionEngine(
        store, start_at_end=False
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 0

    with path.open("ab") as output:
        output.write(payload[20:] + b"\n")

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 1


def test_malformed_record(store, tmp_path):

    path = tmp_path / "conn.log"

    path.write_bytes(b"invalid-json\n")

    append_record(path, record())

    engine = IngestionEngine(
        store, start_at_end=False
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 1
    assert engine.counters["errors"] == 1


def test_file_replacement(store, tmp_path):

    path = tmp_path / "conn.log"

    append_record(path, record())

    engine = IngestionEngine(
        store, start_at_end=False
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    path.rename(tmp_path / "conn.old")

    append_record(
        path, record(1760000002.0)
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 2


def test_transaction_rollback(store):

    event = TelemetryNormalizer().normalize(
        "zeek", "conn", "session-1", record()
    )

    with pytest.raises(RuntimeError):

        with store.connection:

            store.insert_event(event)

            store.update_checkpoint(
                "zeek:conn",
                "session-1",
                1,
                123,
                100
            )

            raise RuntimeError("Simulated failure")

    assert store.count_events() == 0

    assert store.checkpoint("zeek:conn") is None


def test_live_only_initialization(store, tmp_path):

    path = tmp_path / "conn.log"

    append_record(path, record())

    engine = IngestionEngine(
        store, start_at_end=True
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 0

    append_record(
        path, record(1760000003.0)
    )

    engine.process_source(
        "zeek", "conn", path, "session-1"
    )

    assert store.count_events() == 1
