"""Run a monitor's checks, store deduplicated findings and send alerts."""
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel import alerts
from sentinel.checks import CheckError, registry
from sentinel.models import Finding, Monitor, Snapshot, Tenant, utcnow
from sentinel.plans import get_plan

log = logging.getLogger(__name__)


def as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)  # SQLite drops tzinfo


def due_monitor_ids(db: Session, now: datetime | None = None) -> list[int]:
    now = now or utcnow()
    rows = db.execute(
        select(Monitor.id, Monitor.last_run_at, Tenant.plan)
        .join(Tenant).where(Monitor.enabled.is_(True))
    ).all()
    return [
        mid for mid, last, plan in rows
        if last is None or as_utc(last) + timedelta(minutes=get_plan(plan).interval_minutes) <= now
    ]


def run_monitor(db: Session, monitor_id: int) -> list[Finding]:
    monitor = db.get(Monitor, monitor_id)
    if monitor is None or not monitor.enabled:
        return []
    tenant = monitor.tenant
    plan = get_plan(tenant.plan)
    checks = {name: fn for name, fn in registry()[monitor.kind].items() if name in plan.checks}

    new: list[Finding] = []
    errors: list[str] = []
    for name, fn in checks.items():
        snap = db.scalar(select(Snapshot).where(Snapshot.monitor_id == monitor.id, Snapshot.check == name))
        try:
            out = fn(monitor.target, snap.state if snap else None)
        except CheckError as e:
            errors.append(f"{name}: {e}")
            continue
        except Exception as e:  # a bug in one check must not stop the others
            log.exception("check %s crashed on monitor %s", name, monitor.id)
            errors.append(f"{name}: internal error ({type(e).__name__})")
            continue

        if out.state is not None:
            if snap:
                snap.state = out.state
            else:
                db.add(Snapshot(monitor_id=monitor.id, check=name, state=out.state))

        for issue in out.issues:
            fp = issue.fingerprint(name)
            existing = db.scalar(select(Finding).where(Finding.monitor_id == monitor.id,
                                                       Finding.fingerprint == fp))
            if existing:
                existing.last_seen = utcnow()
                continue
            f = Finding(tenant_id=tenant.id, monitor_id=monitor.id, check=name, fingerprint=fp,
                        severity=issue.severity, title=issue.title, data=issue.data)
            db.add(f)
            new.append(f)

    monitor.last_run_at = utcnow()
    monitor.last_error = "; ".join(errors)[:1000] or None
    db.commit()  # persist findings before alerting, so a crash never re-alerts

    if new:
        channels = [c for c in tenant.channels if c.kind.value in plan.channels]
        send_errors = alerts.dispatch(channels, monitor, new)
        for f in new:
            f.alerted = True
        if send_errors:
            monitor.last_error = "; ".join(filter(None, [monitor.last_error, *send_errors]))[:1000]
        db.commit()
    return new
