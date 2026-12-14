from datetime import datetime, timedelta, timezone

import pytest

from sentinel import engine
from sentinel.checks import CheckError, CheckOutput, Issue, certificate, dns_watch
from sentinel.models import AlertChannel, ChannelKind, Finding, Monitor, MonitorKind, Severity, Tenant


@pytest.fixture
def setup(db):
    t = Tenant(name="t", api_key_hash="h", plan="pro")
    db.add(t)
    db.flush()
    m = Monitor(tenant_id=t.id, kind=MonitorKind.domain, target="example.com")
    db.add_all([m, AlertChannel(tenant_id=t.id, kind=ChannelKind.email, config={"to": "a@b.c"})])
    db.commit()
    return t, m


def fake_registry(checks):
    return lambda: {MonitorKind.domain: checks, MonitorKind.email: {}}


def test_dedup_and_alert_once(db, setup, monkeypatch):
    _, m = setup
    sent = []
    monkeypatch.setattr("sentinel.alerts.email.send", lambda cfg, mon, fs: sent.append([f.title for f in fs]))
    issue = Issue("exampie.com", Severity.critical, "look-alike exampie.com")
    monkeypatch.setattr(engine, "registry", fake_registry({"typosquat": lambda t, p: CheckOutput([issue])}))

    assert len(engine.run_monitor(db, m.id)) == 1
    assert engine.run_monitor(db, m.id) == []  # same issue: no new finding, no new alert
    assert sent == [["look-alike exampie.com"]]
    assert db.query(Finding).one().alerted is True


def test_failing_check_does_not_block_others(db, setup, monkeypatch):
    _, m = setup
    monkeypatch.setattr("sentinel.alerts.email.send", lambda *a: None)

    def boom(t, p):
        raise CheckError("quota")

    def crash(t, p):
        raise ZeroDivisionError

    ok = lambda t, p: CheckOutput([Issue("k", Severity.warning, "found")])  # noqa: E731
    monkeypatch.setattr(engine, "registry", fake_registry({"hibp": boom, "dns": crash, "certificate": ok}))
    assert len(engine.run_monitor(db, m.id)) == 1
    db.refresh(m)
    assert "hibp: quota" in m.last_error and "dns: internal error" in m.last_error


def test_alert_failure_is_recorded(db, setup, monkeypatch):
    _, m = setup

    def fail(*a):
        raise OSError("smtp down")

    monkeypatch.setattr("sentinel.alerts.email.send", fail)
    monkeypatch.setattr(engine, "registry", fake_registry(
        {"dns": lambda t, p: CheckOutput([Issue("k", Severity.critical, "x")])}))
    engine.run_monitor(db, m.id)
    db.refresh(m)
    assert "smtp down" in m.last_error


def test_plan_restricts_checks(db, setup, monkeypatch):
    t, m = setup
    t.plan = "free"
    db.commit()
    called = []
    monkeypatch.setattr(engine, "registry", fake_registry(
        {"typosquat": lambda t, p: called.append("typo") or CheckOutput(),
         "dns": lambda t, p: called.append("dns") or CheckOutput()}))
    engine.run_monitor(db, m.id)
    assert called == ["dns"]


def test_min_severity_filter(db, setup, monkeypatch):
    _, m = setup
    sent = []
    monkeypatch.setattr("sentinel.alerts.email.send", lambda cfg, mon, fs: sent.append(len(fs)))
    monkeypatch.setattr(engine, "registry", fake_registry(
        {"dns": lambda t, p: CheckOutput([Issue("a", Severity.info, "info only")])}))
    engine.run_monitor(db, m.id)
    assert sent == []  # channel default min severity is warning


def test_due_monitors(db, setup):
    t, m = setup
    now = datetime.now(timezone.utc)
    assert engine.due_monitor_ids(db, now) == [m.id]
    m.last_run_at = now - timedelta(minutes=30)
    db.commit()
    assert engine.due_monitor_ids(db, now) == []  # pro = every 6h
    m.last_run_at = now - timedelta(hours=7)
    db.commit()
    assert engine.due_monitor_ids(db, now) == [m.id]


def test_dns_diff_baseline_then_change(monkeypatch):
    states = iter([{"A": ["1.1.1.1"], "NS": ["ns1."]}, {"A": ["1.1.1.1"], "NS": ["evil-ns."]}])
    monkeypatch.setattr(dns_watch, "resolve_all", lambda d: next(states))
    first = dns_watch.check("example.com", None)
    assert first.issues == [] and first.state
    second = dns_watch.check("example.com", first.state)
    assert second.issues[0].severity is Severity.critical
    assert second.issues[0].data["changes"]["NS"] == {"added": ["evil-ns."], "removed": ["ns1."]}


def test_cert_thresholds(monkeypatch):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for days, expected in [(60, None), (20, 30), (10, 14), (3, 7), (-1, "expired")]:
        monkeypatch.setattr(certificate, "fetch_not_after", lambda h, d=days: now + timedelta(days=d))
        out = certificate.check("example.com", None, now=now)
        if expected is None:
            assert out.issues == []
        elif expected == "expired":
            assert out.issues[0].key.startswith("expired")
        else:
            assert out.issues[0].data["threshold"] == expected
