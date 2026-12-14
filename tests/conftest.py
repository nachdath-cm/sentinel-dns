import os
import tempfile

_tmp = tempfile.mkdtemp()
os.environ["SENTINEL_DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["SENTINEL_HIBP_API_KEY"] = "test-key"
os.environ["SENTINEL_STRIPE_WEBHOOK_SECRET"] = "whsec_test"
os.environ["SENTINEL_STRIPE_PRICE_PRO"] = "price_pro"
os.environ["SENTINEL_STRIPE_PRICE_BUSINESS"] = "price_biz"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sentinel.db import Base, SessionLocal, engine  # noqa: E402
from sentinel import models  # noqa: E402,F401


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield


@pytest.fixture
def db():
    with SessionLocal() as s:
        yield s


@pytest.fixture
def client():
    from sentinel.api import app

    with TestClient(app) as c:
        yield c


@pytest.fixture
def tenant(client):
    """Returns (headers, tenant_id) for a fresh tenant."""
    def make(name="acme"):
        r = client.post("/v1/tenants", json={"name": name})
        assert r.status_code == 201
        return {"Authorization": f"Bearer {r.json()['api_key']}"}, r.json()["tenant"]["id"]
    return make
