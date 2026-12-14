"""TLS certificate expiry and validity on port 443."""
import socket
import ssl
from datetime import datetime, timezone

from sentinel.checks import CheckError, CheckOutput, Issue
from sentinel.config import get_settings
from sentinel.models import Severity


def fetch_not_after(host: str, port: int = 443) -> datetime:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)


def check(domain: str, _prev: dict | None, now: datetime | None = None) -> CheckOutput:
    now = now or datetime.now(timezone.utc)
    try:
        not_after = fetch_not_after(domain)
    except ssl.SSLCertVerificationError as e:
        return CheckOutput([Issue(
            key=f"invalid:{e.verify_message}",
            severity=Severity.critical,
            title=f"Invalid TLS certificate on {domain}: {e.verify_message}",
            data={"error": str(e)},
        )])
    except (OSError, ssl.SSLError) as e:
        raise CheckError(f"TLS connection to {domain}:443 failed: {e}") from e

    days = (not_after - now).total_seconds() / 86400
    if days < 0:
        return CheckOutput([Issue(
            key=f"expired:{not_after.isoformat()}", severity=Severity.critical,
            title=f"TLS certificate for {domain} expired on {not_after:%Y-%m-%d}",
            data={"not_after": not_after.isoformat()},
        )])
    # One alert per threshold crossed for a given certificate (30, 14, 7, 1 days).
    crossed = [t for t in sorted(get_settings().cert_warn_days) if days <= t]
    if not crossed:
        return CheckOutput()
    threshold = crossed[0]
    return CheckOutput([Issue(
        key=f"expiring:{not_after.isoformat()}:{threshold}",
        severity=Severity.critical if threshold <= 7 else Severity.warning,
        title=f"TLS certificate for {domain} expires in {int(days)} day(s) ({not_after:%Y-%m-%d})",
        data={"not_after": not_after.isoformat(), "days_left": int(days), "threshold": threshold},
    )])
