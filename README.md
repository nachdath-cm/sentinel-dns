# Sentinel — leak & e-reputation monitoring

Multi-tenant SaaS that watches domains and email addresses and alerts by email, Telegram or signed webhook.

| Check | Target | What it detects |
|---|---|---|
| `hibp` | email, domain | Presence in breaches (Have I Been Pwned v3). Domain search needs the domain verified on HIBP. |
| `typosquat` | domain | Registered look-alike domains (dnstwist). Critical when the look-alike has MX records. |
| `certificate` | domain | Invalid TLS cert, expiry at 30/14/7/1 days, expired. |
| `dns` | domain | Changes to A/AAAA/MX/NS/TXT/CAA vs. the last snapshot. NS/MX changes are critical. |

Findings are deduplicated by fingerprint: an issue alerts once, then only `last_seen` moves.

## Plans

| | free | pro | business |
|---|---|---|---|
| Active monitors | 3 | 25 | 250 |
| Check interval | 24 h | 6 h | 1 h |
| Typosquatting | – | ✓ | ✓ |
| Channels | email | email, Telegram, webhook | email, Telegram, webhook |

Plans change through Stripe subscription webhooks (`/v1/billing/stripe-webhook`); put `tenant_id` in the
subscription metadata at checkout. On downgrade, monitors above quota are paused.

## Architecture

```
API (FastAPI) ──► Postgres ◄── worker (Celery) ◄── Redis ◄── beat (every 60 s: enqueue due monitors)
                                   │
                                   └─► HIBP · dnstwist · TLS · DNS ──► alerts: SMTP · Telegram · webhook
```

Every row carries `tenant_id`; the API resolves the tenant from the bearer API key (stored hashed) and
returns 404 for other tenants' objects. A Redis lock per monitor prevents overlapping runs.

## Run

```bash
cp .env.example .env    # fill in HIBP key, SMTP, Telegram bot token, Stripe
docker compose up --build
```

```bash
# create a tenant (needs SENTINEL_SIGNUP_TOKEN if set)
curl -X POST localhost:8000/v1/tenants -H 'x-signup-token: change-me' -H 'content-type: application/json' \
  -d '{"name":"acme"}'
export KEY=snt_...

curl -X POST localhost:8000/v1/monitors -H "authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"kind":"domain","target":"acme.com"}'
curl -X POST localhost:8000/v1/monitors/emails -H "authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"emails":["ceo@acme.com","cfo@acme.com"]}'
curl -X POST localhost:8000/v1/channels -H "authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"kind":"email","config":{"to":"security@acme.com"},"min_severity":"warning"}'
curl -X POST localhost:8000/v1/monitors/1/run -H "authorization: Bearer $KEY"
curl localhost:8000/v1/findings -H "authorization: Bearer $KEY"
```

Interactive API docs: http://localhost:8000/docs

### Webhook signature

Each webhook carries `x-sentinel-timestamp` and `x-sentinel-signature`
= `hex(HMAC_SHA256(secret, timestamp + "." + body))`. The secret is returned once when the channel is created.
Webhook URLs must be https and resolve to public addresses (checked at creation and at each send).

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

Tests run on SQLite with all network calls mocked.

## Not done yet

- Schema migrations (Alembic): tables are created with `create_all` at startup.
- Stripe Checkout / customer portal session endpoints (only the webhook side is implemented).
- Web dashboard; per-tenant rate limiting on the API.
