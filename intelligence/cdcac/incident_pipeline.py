def persist_cycle(
    connection,
    correlation_storage,
    incident_storage,
    snapshot,
    evidence,
    identity
):

    if connection.in_transaction:
        raise RuntimeError(
            "Unexpected active database transaction"
        )

    result = {
        "snapshot_inserted": False,
        "created": 0,
        "consolidated": 0,
        "duplicate": 0
    }

    with connection:

        connection.execute("BEGIN IMMEDIATE")

        inserted = correlation_storage.insert(snapshot)

        if not inserted:
            return result

        result["snapshot_inserted"] = True

        statistics = incident_storage.ingest_snapshot(
            snapshot,
            evidence,
            identity
        )

        result.update(statistics)

    return result
