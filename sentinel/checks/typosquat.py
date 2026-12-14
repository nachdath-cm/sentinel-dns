"""Registered look-alike domains, via the dnstwist CLI (run out of process)."""
import json
import subprocess

from sentinel.checks import CheckError, CheckOutput, Issue
from sentinel.config import get_settings
from sentinel.models import Severity


def run_dnstwist(domain: str) -> list[dict]:
    s = get_settings()
    try:
        proc = subprocess.run(
            [s.dnstwist_bin, "--registered", "--format", "json", "--threads", "20", "--", domain],
            capture_output=True, text=True, timeout=s.dnstwist_timeout, check=True,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise CheckError(f"dnstwist failed: {e}") from e
    try:
        return json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as e:
        raise CheckError("dnstwist returned invalid JSON") from e


def check(domain: str, _prev: dict | None) -> CheckOutput:
    issues = []
    for row in run_dnstwist(domain):
        if row.get("fuzzer") == "*original" or row.get("domain") == domain:
            continue
        mx = [m for m in row.get("dns_mx", []) if m]
        # A look-alike that can receive mail is the classic phishing setup.
        severity = Severity.critical if mx else Severity.warning
        issues.append(Issue(
            key=row["domain"],
            severity=severity,
            title=f"Look-alike domain registered: {row['domain']} ({row.get('fuzzer')})"
                  + (" with MX records" if mx else ""),
            data={k: row.get(k) for k in ("domain", "fuzzer", "dns_a", "dns_aaaa", "dns_mx", "dns_ns")},
        ))
    return CheckOutput(issues)
