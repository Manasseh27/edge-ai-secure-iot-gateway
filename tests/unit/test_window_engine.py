import json
import pytest

from datetime import datetime, timezone, timedelta

from gateway.telemetry.storage import TelemetryStore
from gateway.telemetry.normalizer import TelemetryNormalizer

from gateway.features.persistent_accounting import (
    PersistentAccounting
)

from gateway.features.window_engine import (
    WindowEngine,
    utc_string
)


SESSION = "test-session"

END = datetime(
    2026, 12, 16, 6, 1, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def environment(tmp_path):

    store = TelemetryStore(
        tmp_path / "telemetry.db"
    )

    accounting = PersistentAccounting(store)

    accounting.quality.register(
        "zeek",
        SESSION,
        "validated",
        "Test fixture"
    )

    engine = WindowEngine(store)

    yield store, accounting, engine

    store.close()


def make_flow(
    packets,
    seconds_before_end,
    session=SESSION,
    uid="camera-flow"
):

    timestamp = (
        END - timedelta(seconds=seconds_before_end)
    ).timestamp()

    return TelemetryNormalizer().normalize(
        "zeek",
        "iot_flow_stats",
        session,
        {
            "ts": timestamp,
            "uid": uid,
            "id.orig_h": "10.10.10.11",
            "id.orig_p": 55555,
            "id.resp_h": "10.10.10.15",
            "id.resp_p": 5000,
            "proto": "udp",
            "orig_pkts": packets,
            "resp_pkts": 0,
            "orig_ip_bytes": packets * 100,
            "resp_ip_bytes": 0
        }
    )


def insert_events(store, accounting, *events):

    with store.connection:

        for event in events:

            store.insert_event(event)

    accounting.process_batch()


def device(vectors, device_id="IOT-001"):

    return next(
        vector for vector in vectors
        if vector.device_id == device_id
    )


def test_all_devices_generated(environment):

    store, accounting, engine = environment

    vectors = engine.extract(
        SESSION,
        window_end=END
    )

    assert len(vectors) == 5

    assert len({
        vector.device_id for vector in vectors
    }) == 5


def test_window_traffic_extraction(environment):

    store, accounting, engine = environment

    insert_events(
        store,
        accounting,
        make_flow(10, 70),
        make_flow(30, 50),
        make_flow(50, 30)
    )

    vectors = engine.extract(
        SESSION,
        window_end=END
    )

    camera = device(vectors)

    assert camera.tx_packets == 40
    assert camera.tx_bytes == 4000


def test_window_end_excluded(environment):

    store, accounting, engine = environment

    insert_events(
        store,
        accounting,
        make_flow(10, 70),
        make_flow(30, 30),
        make_flow(50, 0)
    )

    camera = device(
        engine.extract(SESSION, window_end=END)
    )

    assert camera.tx_packets == 20


def test_window_start_included(environment):

    store, accounting, engine = environment

    insert_events(
        store,
        accounting,
        make_flow(10, 70),
        make_flow(30, 60)
    )

    camera = device(
        engine.extract(SESSION, window_end=END)
    )

    assert camera.tx_packets == 20


def test_directional_window_accounting(environment):

    store, accounting, engine = environment

    insert_events(
        store,
        accounting,
        make_flow(10, 70),
        make_flow(30, 30)
    )

    vectors = engine.extract(
        SESSION,
        window_end=END
    )

    camera = device(vectors, "IOT-001")
    server = device(vectors, "IOT-005")

    assert camera.tx_bytes == server.rx_bytes
    assert camera.tx_packets == server.rx_packets


def test_feature_persistence(environment):

    store, accounting, engine = environment

    vectors = engine.extract(
        SESSION,
        window_end=END
    )

    assert engine.persist(vectors) == 5

    assert store.connection.execute("""
        SELECT COUNT(*) FROM feature_vectors
    """).fetchone()[0] == 5


def test_duplicate_window_upsert(environment):

    store, accounting, engine = environment

    vectors = engine.extract(
        SESSION,
        window_end=END
    )

    engine.persist(vectors)
    engine.persist(vectors)

    assert store.connection.execute("""
        SELECT COUNT(*) FROM feature_vectors
    """).fetchone()[0] == 5


def test_training_remains_disabled(environment):

    store, accounting, engine = environment

    vectors = engine.extract(
        SESSION,
        window_end=END
    )

    engine.persist(vectors)

    assert store.connection.execute("""
        SELECT COUNT(*)
        FROM feature_vectors
        WHERE training_eligible = 1
    """).fetchone()[0] == 0


def test_unverified_session_quality(environment):

    store, accounting, engine = environment

    vectors = engine.extract(
        "unknown-session",
        window_end=END
    )

    assert all(
        vector.quality_status == "unverified"
        for vector in vectors
    )


def test_window_alignment(environment):

    store, accounting, engine = environment

    now = END + timedelta(seconds=13)

    aligned = engine.aligned_window_end(now)

    assert aligned == END


def test_window_duration(environment):

    store, accounting, engine = environment

    vector = device(
        engine.extract(SESSION, window_end=END)
    )

    assert vector.window_seconds == 60

    assert vector.window_start == utc_string(
        END - timedelta(seconds=60)
    )


def test_serialized_feature_vector(environment):

    store, accounting, engine = environment

    engine.persist(
        engine.extract(SESSION, window_end=END)
    )

    row = store.connection.execute("""
        SELECT payload
        FROM feature_vectors
        WHERE device_id = 'IOT-001'
    """).fetchone()

    payload = json.loads(row[0])

    assert payload["device_id"] == "IOT-001"
    assert payload["schema_version"] == "1.0.0"
    assert payload["window_seconds"] == 60
