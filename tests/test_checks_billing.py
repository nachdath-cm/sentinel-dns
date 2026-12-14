import hashlib
import hmac
import json
import time

import httpx

from sentinel.checks import hibp, typosquat
from sentinel.models import Monitor, MonitorKind, Severity, Tenant


def test_hibp_email(monkeypatch):
    def fake_get(url, headers, timeout):
        assert headers["hibp-api-key"] == "test-key"
        return httpx.Response(200, json=[{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04",
                                          "DataClasses": ["Email addresses", "Passwords"]}])
    monkeypatch.setattr(httpx, "get", fake_get)
    out = hibp.check_email("a@x.com", None)
    assert out.issues[0].severity is Severity.critical and out.issues[0].key == "a@x.com:Adobe"


def test_hibp_not_found(monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: httpx.Response(404))
    assert hibp.check_email("a@x.com", None).issues == []


def test_typosquat(monkeypatch):
    monkeypatch.setattr(typosquat, "run_dnstwist", lambda d: [
        {"fuzzer": "*original", "domain": "acme.com"},
        {"fuzzer": "homoglyph", "domain": "acrne.com", "dns_mx": ["mx.acrne.com"]},
        {"fuzzer": "addition", "domain": "acmes.com", "dns_mx": [""]},
    ])
    issues = {i.key: i.severity for i in typosquat.check("acme.com", None).issues}
    assert issues == {"acrne.com": Severity.critical, "acmes.com": Severity.warning}


def _signed(payload: dict, secret="whsec_test"):
    body = json.dumps(payload).encode()
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return body, f"t={ts},v1={sig}"


def _sub_event(etype, tenant_id, price="price_pro", status="active"):
    return {"type": etype, "data": {"object": {
        "customer": "cus_1", "status": status, "metadata": {"tenant_id": str(tenant_id)},
        "items": {"data": [{"price": {"id": price}}]}}}}


def test_stripe_upgrade_and_downgrade(client, tenant, db):
    h, tid = tenant()
    body, sig = _signed(_sub_event("customer.subscription.created", tid))
    r = client.post("/v1/billing/stripe-webhook", content=body, headers={"stripe-signature": sig})
    assert r.json() == {"result": "pro"}

    for i in range(5):
        db.add(Monitor(tenant_id=tid, kind=MonitorKind.email, target=f"u{i}@x.com"))
    db.commit()

    body, sig = _signed(_sub_event("customer.subscription.deleted", tid))
    assert client.post("/v1/billing/stripe-webhook", content=body,
                       headers={"stripe-signature": sig}).json() == {"result": "free"}
    db.expire_all()
    assert db.get(Tenant, tid).plan == "free"
    assert sum(m.enabled for m in db.query(Monitor).filter_by(tenant_id=tid)) == 3


def test_stripe_bad_signature(client, tenant):
    _, tid = tenant()
    body, _ = _signed(_sub_event("customer.subscription.created", tid))
    r = client.post("/v1/billing/stripe-webhook", content=body, headers={"stripe-signature": "t=1,v1=bad"})
    assert r.status_code == 400
