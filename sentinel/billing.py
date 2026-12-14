"""Stripe subscription webhooks -> tenant plan. No Stripe SDK needed for this."""
import hashlib
import hmac
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.config import get_settings
from sentinel.models import Monitor, Tenant
from sentinel.plans import get_plan

TOLERANCE_SECONDS = 300


class BadSignature(Exception):
    pass


def verify_stripe_signature(payload: bytes, header: str, secret: str, now: float | None = None) -> None:
    parts: dict[str, list[str]] = {}
    for item in header.split(","):
        k, _, v = item.strip().partition("=")
        parts.setdefault(k, []).append(v)
    try:
        ts = int(parts["t"][0])
    except (KeyError, ValueError) as e:
        raise BadSignature("missing timestamp") from e
    if abs((now or time.time()) - ts) > TOLERANCE_SECONDS:
        raise BadSignature("timestamp outside tolerance")
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, sig) for sig in parts.get("v1", [])):
        raise BadSignature("signature mismatch")


def plan_for_price(price_id: str | None) -> str:
    s = get_settings()
    if price_id and price_id == s.stripe_price_business:
        return "business"
    if price_id and price_id == s.stripe_price_pro:
        return "pro"
    return "free"


def enforce_limits(db: Session, tenant: Tenant) -> None:
    """After a downgrade, keep the oldest monitors within quota and pause the rest."""
    limit = get_plan(tenant.plan).max_monitors
    monitors = db.scalars(select(Monitor).where(Monitor.tenant_id == tenant.id, Monitor.enabled.is_(True))
                          .order_by(Monitor.created_at, Monitor.id)).all()
    for m in monitors[limit:]:
        m.enabled = False


def handle_event(db: Session, event: dict) -> str:
    etype = event.get("type", "")
    if not etype.startswith("customer.subscription."):
        return "ignored"
    sub = event["data"]["object"]
    tenant = db.scalar(select(Tenant).where(Tenant.stripe_customer_id == sub.get("customer")))
    if tenant is None and (tid := (sub.get("metadata") or {}).get("tenant_id")):
        tenant = db.get(Tenant, int(tid))
        if tenant:
            tenant.stripe_customer_id = sub.get("customer")
    if tenant is None:
        return "unknown tenant"

    if etype == "customer.subscription.deleted" or sub.get("status") not in ("active", "trialing"):
        tenant.plan = "free"
    else:
        items = (sub.get("items") or {}).get("data") or [{}]
        tenant.plan = plan_for_price((items[0].get("price") or {}).get("id"))
    enforce_limits(db, tenant)
    db.commit()
    return tenant.plan
