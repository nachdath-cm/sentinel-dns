"""Detect changes to a domain's DNS records against the last snapshot."""
import hashlib
import json

import dns.exception
import dns.resolver

from sentinel.checks import CheckError, CheckOutput, Issue
from sentinel.models import Severity

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA")
# Changes to these are how domains get hijacked or mail gets redirected.
CRITICAL_TYPES = {"NS", "MX"}


def resolve_all(domain: str) -> dict[str, list[str]]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 10
    state: dict[str, list[str]] = {}
    for rtype in RECORD_TYPES:
        try:
            answer = resolver.resolve(domain, rtype)
            state[rtype] = sorted(r.to_text() for r in answer)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            state[rtype] = []
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as e:
            raise CheckError(f"DNS lookup {domain} {rtype} failed: {e}") from e
    return state


def diff(prev: dict[str, list[str]], cur: dict[str, list[str]]) -> dict[str, dict[str, list[str]]]:
    changes = {}
    for rtype in sorted(set(prev) | set(cur)):
        before, after = set(prev.get(rtype, [])), set(cur.get(rtype, []))
        if before != after:
            changes[rtype] = {"added": sorted(after - before), "removed": sorted(before - after)}
    return changes


def check(domain: str, prev: dict | None) -> CheckOutput:
    cur = resolve_all(domain)
    if prev is None:  # first run: record a baseline, nothing to compare yet
        return CheckOutput(state=cur)
    changes = diff(prev, cur)
    if not changes:
        return CheckOutput(state=cur)
    digest = hashlib.sha256(json.dumps([prev, cur], sort_keys=True).encode()).hexdigest()[:16]
    severity = Severity.critical if CRITICAL_TYPES & changes.keys() else Severity.warning
    return CheckOutput(
        [Issue(
            key=f"change:{digest}",
            severity=severity,
            title=f"DNS records changed for {domain}: {', '.join(changes)}",
            data={"changes": changes},
        )],
        state=cur,
    )
