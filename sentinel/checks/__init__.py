"""Checks. Each check is `run(target, previous_state) -> CheckOutput`.

A check returns the issues it currently sees; the engine deduplicates them by
fingerprint so the same issue alerts only once.
"""
import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable

from sentinel.models import MonitorKind, Severity


class CheckError(Exception):
    """The check could not run (network, quota, misconfiguration)."""


@dataclass
class Issue:
    key: str  # stable identity of the issue, hashed into the fingerprint
    severity: Severity
    title: str
    data: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self, check: str) -> str:
        return hashlib.sha256(f"{check}:{self.key}".encode()).hexdigest()


@dataclass
class CheckOutput:
    issues: list[Issue] = field(default_factory=list)
    state: dict[str, Any] | None = None  # new snapshot to persist, if any


CheckFn = Callable[[str, dict | None], CheckOutput]


def registry() -> dict[MonitorKind, dict[str, CheckFn]]:
    from sentinel.checks import certificate, dns_watch, hibp, typosquat

    return {
        MonitorKind.email: {"hibp": hibp.check_email},
        MonitorKind.domain: {
            "hibp": hibp.check_domain,
            "typosquat": typosquat.check,
            "certificate": certificate.check,
            "dns": dns_watch.check,
        },
    }
