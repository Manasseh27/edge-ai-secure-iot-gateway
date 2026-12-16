from types import SimpleNamespace

import pytest

from gateway.features.accounting import COUNTERS

from gateway.features.reconciliation import (
    reconcile_completed_flow
)


def final_event(duration=0.25, **overrides):

    metrics = {
        "duration": duration,
        "orig_pkts": 8,
        "resp_pkts": 6,
        "orig_ip_bytes": 800,
        "resp_ip_bytes": 433
    }

    metrics.update(overrides)

    return SimpleNamespace(
        event_type="flow_end",
        metrics=metrics
    )


def result(**overrides):

    values = {
        "closed": True,
        "baseline": True,
        "counter_regressions": (),
        "missing_counters": (),
        "orig_pkts": 0,
        "resp_pkts": 0,
        "orig_ip_bytes": 0,
        "resp_ip_bytes": 0
    }

    values.update(overrides)

    return SimpleNamespace(**values)


def zero_accounted():

    return dict.fromkeys(COUNTERS, 0)


def test_short_flow_baseline_recovered():

    delta = result()

    corrected = reconcile_completed_flow(
        final_event(),
        delta,
        zero_accounted()
    )

    assert corrected

    assert delta.orig_pkts == 8
    assert delta.resp_pkts == 6

    assert delta.orig_ip_bytes == 800
    assert delta.resp_ip_bytes == 433

    assert not delta.baseline


def test_partial_accounting_reconciled():

    delta = result(
        orig_pkts=1,
        resp_pkts=1,
        orig_ip_bytes=100,
        resp_ip_bytes=50
    )

    previous = {
        "orig_pkts": 4,
        "resp_pkts": 3,
        "orig_ip_bytes": 400,
        "resp_ip_bytes": 200
    }

    reconcile_completed_flow(
        final_event(),
        delta,
        previous
    )

    assert previous["orig_pkts"] + delta.orig_pkts == 8

    assert previous["resp_pkts"] + delta.resp_pkts == 6

    assert (
        previous["orig_ip_bytes"]
        + delta.orig_ip_bytes
    ) == 800

    assert (
        previous["resp_ip_bytes"]
        + delta.resp_ip_bytes
    ) == 433


def test_no_double_counting():

    event = final_event()

    delta = result()

    previous = {
        name: event.metrics[name]
        for name in COUNTERS
    }

    assert not reconcile_completed_flow(
        event,
        delta,
        previous
    )

    assert all(
        getattr(delta, name) == 0
        for name in COUNTERS
    )


def test_long_lived_flow_not_backfilled():

    delta = result()

    assert not reconcile_completed_flow(
        final_event(duration=300),
        delta,
        zero_accounted()
    )

    assert delta.orig_pkts == 0


def test_periodic_update_not_reconciled():

    event = final_event()

    event.event_type = "flow_update"

    assert not reconcile_completed_flow(
        event,
        result(),
        zero_accounted()
    )


def test_regression_not_reconciled():

    delta = result(
        counter_regressions=("orig_pkts",)
    )

    assert not reconcile_completed_flow(
        final_event(),
        delta,
        zero_accounted()
    )


def test_missing_counters_not_reconciled():

    delta = result(
        missing_counters=("resp_pkts",)
    )

    assert not reconcile_completed_flow(
        final_event(),
        delta,
        zero_accounted()
    )


@pytest.mark.parametrize(
    "duration",
    [None, -1, float("nan"), float("inf"), True]
)
def test_invalid_duration_rejected(duration):

    assert not reconcile_completed_flow(
        final_event(duration=duration),
        result(),
        zero_accounted()
    )


def test_inconsistent_prior_accounting_rejected():

    previous = zero_accounted()

    previous["orig_pkts"] = 100

    delta = result()

    assert not reconcile_completed_flow(
        final_event(),
        delta,
        previous
    )

    assert delta.orig_pkts == 0


def test_final_only_flow_not_double_counted():

    event = final_event()

    delta = result(**{
        name: event.metrics[name]
        for name in COUNTERS
    })

    assert not reconcile_completed_flow(
        event,
        delta,
        zero_accounted()
    )

    assert delta.orig_pkts == 8
    assert delta.resp_pkts == 6
