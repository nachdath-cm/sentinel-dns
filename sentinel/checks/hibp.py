"""Have I Been Pwned v3: breaches for an email, or for a verified domain."""
from urllib.parse import quote

import httpx

from sentinel.checks import CheckError, CheckOutput, Issue
from sentinel.config import get_settings
from sentinel.models import Severity

API = "https://haveibeenpwned.com/api/v3"
SENSITIVE = {"Passwords", "Credit cards", "Bank account numbers", "Security questions and answers"}


def _get(path: str) -> httpx.Response:
    s = get_settings()
    if not s.hibp_api_key:
        raise CheckError("SENTINEL_HIBP_API_KEY is not set")
    try:
        r = httpx.get(
            f"{API}{path}",
            headers={"hibp-api-key": s.hibp_api_key, "user-agent": s.hibp_user_agent},
            timeout=20,
        )
    except httpx.HTTPError as e:
        raise CheckError(f"HIBP request failed: {e}") from e
    if r.status_code == 429:
        raise CheckError(f"HIBP rate limited, retry after {r.headers.get('retry-after', '?')}s")
    if r.status_code in (401, 403):
        raise CheckError(f"HIBP refused the request ({r.status_code}): check the API key or domain verification")
    if r.status_code not in (200, 404):
        raise CheckError(f"HIBP returned HTTP {r.status_code}")
    return r


def _breaches() -> dict[str, dict]:
    r = _get("/breaches")
    return {b["Name"]: b for b in r.json()} if r.status_code == 200 else {}


def _severity(breach: dict) -> Severity:
    return Severity.critical if SENSITIVE & set(breach.get("DataClasses", [])) else Severity.warning


def check_email(email: str, _prev: dict | None) -> CheckOutput:
    r = _get(f"/breachedaccount/{quote(email)}?truncateResponse=false")
    if r.status_code == 404:
        return CheckOutput()
    issues = [
        Issue(
            key=f"{email}:{b['Name']}",
            severity=_severity(b),
            title=f"{email} found in the {b.get('Title', b['Name'])} breach ({b.get('BreachDate', '?')})",
            data={"email": email, "breach": b["Name"], "date": b.get("BreachDate"),
                  "data_classes": b.get("DataClasses", [])},
        )
        for b in r.json()
    ]
    return CheckOutput(issues)


def check_domain(domain: str, _prev: dict | None) -> CheckOutput:
    """Needs the domain to be verified in the HIBP dashboard of the API key owner."""
    r = _get(f"/breacheddomain/{quote(domain)}")
    if r.status_code == 404:
        return CheckOutput()
    catalog = _breaches()
    issues = []
    for alias, names in r.json().items():
        email = f"{alias}@{domain}"
        for name in names:
            b = catalog.get(name, {"Name": name})
            issues.append(Issue(
                key=f"{email}:{name}",
                severity=_severity(b),
                title=f"{email} found in the {b.get('Title', name)} breach",
                data={"email": email, "breach": name, "date": b.get("BreachDate"),
                      "data_classes": b.get("DataClasses", [])},
            ))
    return CheckOutput(issues)
