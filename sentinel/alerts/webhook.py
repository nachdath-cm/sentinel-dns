"""Outgoing webhooks, signed with HMAC-SHA256 so receivers can verify them.

Receivers check: hex(hmac_sha256(secret, f"{X-Sentinel-Timestamp}.{body}")) == X-Sentinel-Signature
"""
import hashlib
import hmac
import ipaddress
import json
import socket
import time
from urllib.parse import urlparse

import httpx


class UnsafeURL(ValueError):
    pass


def assert_public_url(url: str) -> None:
    """Refuse URLs that would make the server call its own network (SSRF)."""
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname:
        raise UnsafeURL("webhook URL must be https://")
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnsafeURL(f"cannot resolve {p.hostname}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise UnsafeURL(f"{p.hostname} resolves to non-public address {ip}")


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def send(config: dict, monitor, findings) -> None:
    url = config["url"]
    assert_public_url(url)  # re-check at send time: DNS may have changed since creation
    body = json.dumps({
        "event": "findings.new",
        "monitor": {"id": monitor.id, "kind": monitor.kind.value, "target": monitor.target},
        "findings": [
            {"id": f.id, "check": f.check, "severity": f.severity.value, "title": f.title,
             "data": f.data, "first_seen": f.first_seen.isoformat()}
            for f in findings
        ],
    }, default=str).encode()
    ts = str(int(time.time()))
    r = httpx.post(url, content=body, timeout=15, follow_redirects=False, headers={
        "content-type": "application/json",
        "x-sentinel-timestamp": ts,
        "x-sentinel-signature": sign(config.get("secret", ""), ts, body),
    })
    r.raise_for_status()
