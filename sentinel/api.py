import json
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinel import alerts, billing
from sentinel.alerts.webhook import UnsafeURL, assert_public_url
from sentinel.config import get_settings
from sentinel.db import get_db, init_db
from sentinel.models import (AlertChannel, ChannelKind, Finding, Monitor, MonitorKind, Severity, Tenant,
                             hash_key, new_api_key)
from sentinel.plans import get_plan

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Sentinel", version="0.1.0", lifespan=lifespan)
DB = Annotated[Session, Depends(get_db)]


def current_tenant(db: DB, authorization: Annotated[str | None, Header()] = None) -> Tenant:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer API key")
    tenant = db.scalar(select(Tenant).where(Tenant.api_key_hash == hash_key(authorization[7:])))
    if tenant is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid API key")
    return tenant


TenantDep = Annotated[Tenant, Depends(current_tenant)]


# ---------- schemas ----------

class TenantIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class TenantOut(BaseModel):
    id: int
    name: str
    plan: str
    model_config = {"from_attributes": True}


class MonitorIn(BaseModel):
    kind: MonitorKind
    target: str

    @field_validator("target")
    @classmethod
    def _norm(cls, v: str) -> str:
        return v.strip().lower().rstrip(".")


class EmailsIn(BaseModel):
    emails: list[EmailStr] = Field(min_length=1, max_length=500)


class MonitorPatch(BaseModel):
    enabled: bool


class MonitorOut(BaseModel):
    id: int
    kind: MonitorKind
    target: str
    enabled: bool
    last_run_at: datetime | None
    last_error: str | None
    model_config = {"from_attributes": True}


class ChannelIn(BaseModel):
    kind: ChannelKind
    config: dict
    min_severity: Severity = Severity.warning


class ChannelOut(BaseModel):
    id: int
    kind: ChannelKind
    config: dict
    min_severity: Severity
    enabled: bool
    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: int
    monitor_id: int
    check: str
    severity: Severity
    title: str
    data: dict
    first_seen: datetime
    last_seen: datetime
    alerted: bool
    model_config = {"from_attributes": True}


# ---------- tenants ----------

@app.post("/v1/tenants", status_code=201)
def create_tenant(body: TenantIn, db: DB, x_signup_token: Annotated[str | None, Header()] = None):
    token = get_settings().signup_token
    if token and not secrets.compare_digest(x_signup_token or "", token):
        raise HTTPException(403, "signup token required")
    key = new_api_key()
    tenant = Tenant(name=body.name, api_key_hash=hash_key(key))
    db.add(tenant)
    db.commit()
    return {"tenant": TenantOut.model_validate(tenant), "api_key": key}


@app.get("/v1/me")
def me(tenant: TenantDep, db: DB):
    plan = get_plan(tenant.plan)
    used = db.scalar(select(func.count()).select_from(Monitor).where(Monitor.tenant_id == tenant.id,
                                                                     Monitor.enabled.is_(True)))
    return {"tenant": TenantOut.model_validate(tenant),
            "plan": {"name": plan.name, "max_monitors": plan.max_monitors, "used_monitors": used,
                     "interval_minutes": plan.interval_minutes, "checks": sorted(plan.checks),
                     "channels": sorted(plan.channels)}}


@app.post("/v1/me/rotate-key")
def rotate_key(tenant: TenantDep, db: DB):
    key = new_api_key()
    tenant.api_key_hash = hash_key(key)
    db.commit()
    return {"api_key": key}


# ---------- monitors ----------

def _get_monitor(db: Session, tenant: Tenant, monitor_id: int) -> Monitor:
    m = db.get(Monitor, monitor_id)
    if m is None or m.tenant_id != tenant.id:  # never reveal other tenants' objects
        raise HTTPException(404, "monitor not found")
    return m


def _check_quota(db: Session, tenant: Tenant, adding: int) -> None:
    used = db.scalar(select(func.count()).select_from(Monitor).where(Monitor.tenant_id == tenant.id,
                                                                     Monitor.enabled.is_(True)))
    limit = get_plan(tenant.plan).max_monitors
    if used + adding > limit:
        raise HTTPException(402, f"plan '{tenant.plan}' allows {limit} active monitors ({used} in use)")


def _validate_target(kind: MonitorKind, target: str) -> None:
    if kind is MonitorKind.domain and not DOMAIN_RE.match(target):
        raise HTTPException(422, "invalid domain name")
    if kind is MonitorKind.email:
        try:
            EmailsIn(emails=[target])
        except ValueError:
            raise HTTPException(422, "invalid email address")


@app.get("/v1/monitors", response_model=list[MonitorOut])
def list_monitors(tenant: TenantDep, db: DB):
    return db.scalars(select(Monitor).where(Monitor.tenant_id == tenant.id).order_by(Monitor.id)).all()


@app.post("/v1/monitors", response_model=MonitorOut, status_code=201)
def create_monitor(body: MonitorIn, tenant: TenantDep, db: DB):
    _validate_target(body.kind, body.target)
    if db.scalar(select(Monitor).where(Monitor.tenant_id == tenant.id, Monitor.kind == body.kind,
                                       Monitor.target == body.target)):
        raise HTTPException(409, "already monitored")
    _check_quota(db, tenant, 1)
    m = Monitor(tenant_id=tenant.id, kind=body.kind, target=body.target)
    db.add(m)
    db.commit()
    return m


@app.post("/v1/monitors/emails", response_model=list[MonitorOut], status_code=201)
def create_email_monitors(body: EmailsIn, tenant: TenantDep, db: DB):
    """Add a list of emails at once; already-monitored addresses are skipped."""
    wanted = sorted({str(e).lower() for e in body.emails})
    existing = set(db.scalars(select(Monitor.target).where(Monitor.tenant_id == tenant.id,
                                                           Monitor.kind == MonitorKind.email)))
    fresh = [e for e in wanted if e not in existing]
    _check_quota(db, tenant, len(fresh))
    created = [Monitor(tenant_id=tenant.id, kind=MonitorKind.email, target=e) for e in fresh]
    db.add_all(created)
    db.commit()
    return created


@app.get("/v1/monitors/{monitor_id}", response_model=MonitorOut)
def get_monitor(monitor_id: int, tenant: TenantDep, db: DB):
    return _get_monitor(db, tenant, monitor_id)


@app.patch("/v1/monitors/{monitor_id}", response_model=MonitorOut)
def patch_monitor(monitor_id: int, body: MonitorPatch, tenant: TenantDep, db: DB):
    m = _get_monitor(db, tenant, monitor_id)
    if body.enabled and not m.enabled:
        _check_quota(db, tenant, 1)
    m.enabled = body.enabled
    db.commit()
    return m


@app.delete("/v1/monitors/{monitor_id}", status_code=204)
def delete_monitor(monitor_id: int, tenant: TenantDep, db: DB):
    db.delete(_get_monitor(db, tenant, monitor_id))
    db.commit()


@app.post("/v1/monitors/{monitor_id}/run", status_code=202)
def run_now(monitor_id: int, tenant: TenantDep, db: DB):
    m = _get_monitor(db, tenant, monitor_id)
    if not m.enabled:
        raise HTTPException(409, "monitor is paused")
    from sentinel.worker import _lock, run_monitor_task

    if not _lock(m.id):
        raise HTTPException(409, "a run is already in progress")
    run_monitor_task.delay(m.id)
    return {"queued": m.id}


# ---------- alert channels ----------

REQUIRED_CONFIG = {ChannelKind.email: "to", ChannelKind.telegram: "chat_id", ChannelKind.webhook: "url"}


@app.get("/v1/channels", response_model=list[ChannelOut])
def list_channels(tenant: TenantDep, db: DB):
    out = []
    for ch in db.scalars(select(AlertChannel).where(AlertChannel.tenant_id == tenant.id)):
        item = ChannelOut.model_validate(ch)
        item.config = {k: ("***" if k == "secret" else v) for k, v in ch.config.items()}
        out.append(item)
    return out


@app.post("/v1/channels", status_code=201)
def create_channel(body: ChannelIn, tenant: TenantDep, db: DB):
    if body.kind.value not in get_plan(tenant.plan).channels:
        raise HTTPException(402, f"{body.kind.value} alerts are not included in plan '{tenant.plan}'")
    field = REQUIRED_CONFIG[body.kind]
    if not str(body.config.get(field, "")).strip():
        raise HTTPException(422, f"config.{field} is required")
    config = {field: str(body.config[field]).strip()}
    if body.kind is ChannelKind.email:
        try:
            EmailsIn(emails=[config["to"]])
        except ValueError:
            raise HTTPException(422, "config.to must be an email address")
    if body.kind is ChannelKind.webhook:
        try:
            assert_public_url(config["url"])
        except UnsafeURL as e:
            raise HTTPException(422, str(e))
        config["secret"] = secrets.token_hex(32)
    ch = AlertChannel(tenant_id=tenant.id, kind=body.kind, config=config, min_severity=body.min_severity)
    db.add(ch)
    db.commit()
    # The webhook secret is returned here once; it is redacted from later reads.
    return ChannelOut.model_validate(ch)


@app.delete("/v1/channels/{channel_id}", status_code=204)
def delete_channel(channel_id: int, tenant: TenantDep, db: DB):
    ch = db.get(AlertChannel, channel_id)
    if ch is None or ch.tenant_id != tenant.id:
        raise HTTPException(404, "channel not found")
    db.delete(ch)
    db.commit()


@app.post("/v1/channels/{channel_id}/test")
def test_channel(channel_id: int, tenant: TenantDep, db: DB):
    ch = db.get(AlertChannel, channel_id)
    if ch is None or ch.tenant_id != tenant.id:
        raise HTTPException(404, "channel not found")
    fake_monitor = Monitor(id=0, tenant_id=tenant.id, kind=MonitorKind.domain, target="test.sentinel")
    fake = Finding(id=0, monitor_id=0, check="test", fingerprint="", severity=Severity.critical,
                   title="This is a test alert from Sentinel", data={}, first_seen=datetime.now())
    errors = alerts.dispatch([ch], fake_monitor, [fake])
    if errors:
        raise HTTPException(502, errors[0])
    return {"sent": True}


# ---------- findings ----------

@app.get("/v1/findings", response_model=list[FindingOut])
def list_findings(tenant: TenantDep, db: DB,
                  monitor_id: int | None = None,
                  severity: Severity | None = None,
                  check: Literal["hibp", "typosquat", "certificate", "dns"] | None = None,
                  limit: int = Query(100, le=500), offset: int = 0):
    q = select(Finding).where(Finding.tenant_id == tenant.id)
    if monitor_id is not None:
        q = q.where(Finding.monitor_id == monitor_id)
    if severity is not None:
        q = q.where(Finding.severity == severity)
    if check is not None:
        q = q.where(Finding.check == check)
    return db.scalars(q.order_by(Finding.first_seen.desc(), Finding.id.desc()).limit(limit).offset(offset)).all()


# ---------- billing ----------

@app.post("/v1/billing/stripe-webhook")
async def stripe_webhook(request: Request, db: DB, stripe_signature: Annotated[str, Header()] = ""):
    secret = get_settings().stripe_webhook_secret
    if not secret:
        raise HTTPException(503, "billing is not configured")
    payload = await request.body()
    try:
        billing.verify_stripe_signature(payload, stripe_signature, secret)
    except billing.BadSignature as e:
        raise HTTPException(400, f"invalid signature: {e}")
    return {"result": billing.handle_event(db, json.loads(payload))}


@app.get("/healthz")
def healthz():
    return {"ok": True}
