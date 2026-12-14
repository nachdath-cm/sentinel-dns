"""Subscription plans and the limits they enforce."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    name: str
    max_monitors: int
    interval_minutes: int  # how often each monitor is checked
    checks: frozenset[str]
    channels: frozenset[str]


ALL_CHECKS = frozenset({"hibp", "typosquat", "certificate", "dns"})

PLANS: dict[str, Plan] = {
    "free": Plan("free", 3, 24 * 60, frozenset({"hibp", "certificate", "dns"}), frozenset({"email"})),
    "pro": Plan("pro", 25, 6 * 60, ALL_CHECKS, frozenset({"email", "telegram", "webhook"})),
    "business": Plan("business", 250, 60, ALL_CHECKS, frozenset({"email", "telegram", "webhook"})),
}


def get_plan(name: str) -> Plan:
    return PLANS.get(name, PLANS["free"])
