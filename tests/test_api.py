from sentinel.models import Tenant


def test_auth_required(client):
    assert client.get("/v1/monitors").status_code == 401
    assert client.get("/v1/monitors", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_monitor_crud_and_validation(client, tenant):
    h, _ = tenant()
    r = client.post("/v1/monitors", json={"kind": "domain", "target": "Example.COM."}, headers=h)
    assert r.status_code == 201 and r.json()["target"] == "example.com"
    assert client.post("/v1/monitors", json={"kind": "domain", "target": "example.com"}, headers=h).status_code == 409
    assert client.post("/v1/monitors", json={"kind": "domain", "target": "not a domain"}, headers=h).status_code == 422
    assert client.post("/v1/monitors", json={"kind": "email", "target": "nope"}, headers=h).status_code == 422
    mid = r.json()["id"]
    assert client.patch(f"/v1/monitors/{mid}", json={"enabled": False}, headers=h).json()["enabled"] is False
    assert client.delete(f"/v1/monitors/{mid}", headers=h).status_code == 204
    assert client.get("/v1/monitors", headers=h).json() == []


def test_tenant_isolation(client, tenant):
    ha, _ = tenant("a")
    hb, _ = tenant("b")
    mid = client.post("/v1/monitors", json={"kind": "domain", "target": "a.com"}, headers=ha).json()["id"]
    assert client.get(f"/v1/monitors/{mid}", headers=hb).status_code == 404
    assert client.delete(f"/v1/monitors/{mid}", headers=hb).status_code == 404
    assert client.get("/v1/monitors", headers=hb).json() == []
    assert client.get("/v1/monitors", headers=ha).json()[0]["id"] == mid


def test_bulk_emails_and_quota(client, tenant):
    h, _ = tenant()
    r = client.post("/v1/monitors/emails", json={"emails": ["a@x.com", "B@x.com", "a@x.com"]}, headers=h)
    assert r.status_code == 201 and sorted(m["target"] for m in r.json()) == ["a@x.com", "b@x.com"]
    # free plan = 3 monitors
    r = client.post("/v1/monitors/emails", json={"emails": ["c@x.com", "d@x.com"]}, headers=h)
    assert r.status_code == 402
    assert client.get("/v1/me", headers=h).json()["plan"]["used_monitors"] == 2


def test_channel_plan_gating(client, tenant, db):
    h, tid = tenant()
    r = client.post("/v1/channels", json={"kind": "telegram", "config": {"chat_id": "1"}}, headers=h)
    assert r.status_code == 402
    assert client.post("/v1/channels", json={"kind": "email", "config": {"to": "x"}}, headers=h).status_code == 422
    assert client.post("/v1/channels", json={"kind": "email", "config": {"to": "sec@x.com"}}, headers=h).status_code == 201
    db.get(Tenant, tid).plan = "pro"
    db.commit()
    assert client.post("/v1/channels", json={"kind": "telegram", "config": {"chat_id": "1"}}, headers=h).status_code == 201


def test_webhook_channel_rejects_private_urls(client, tenant, db):
    h, tid = tenant()
    db.get(Tenant, tid).plan = "pro"
    db.commit()
    for url in ["http://example.com/hook", "https://127.0.0.1/hook", "https://localhost/hook"]:
        r = client.post("/v1/channels", json={"kind": "webhook", "config": {"url": url}}, headers=h)
        assert r.status_code == 422, url


def test_rotate_key(client, tenant):
    h, _ = tenant()
    new = client.post("/v1/me/rotate-key", headers=h).json()["api_key"]
    assert client.get("/v1/me", headers=h).status_code == 401
    assert client.get("/v1/me", headers={"Authorization": f"Bearer {new}"}).status_code == 200
