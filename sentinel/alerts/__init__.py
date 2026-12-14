"""Alert delivery. A channel sends a batch of new findings for one monitor."""
import logging

from sentinel.models import AlertChannel, ChannelKind, Finding, Monitor, Severity

log = logging.getLogger(__name__)

RANK = {Severity.info: 0, Severity.warning: 1, Severity.critical: 2}


def render_text(monitor: Monitor, findings: list[Finding]) -> str:
    lines = [f"[Sentinel] {len(findings)} new finding(s) for {monitor.target}", ""]
    lines += [f"- [{f.severity.value.upper()}] {f.title}" for f in findings]
    return "\n".join(lines)


def dispatch(channels: list[AlertChannel], monitor: Monitor, findings: list[Finding]) -> list[str]:
    """Send to every enabled channel. Returns error messages; never raises."""
    from sentinel.alerts import email, telegram, webhook

    senders = {ChannelKind.email: email.send, ChannelKind.telegram: telegram.send,
               ChannelKind.webhook: webhook.send}
    errors = []
    for ch in channels:
        if not ch.enabled:
            continue
        selected = [f for f in findings if RANK[f.severity] >= RANK[ch.min_severity]]
        if not selected:
            continue
        try:
            senders[ch.kind](ch.config, monitor, selected)
        except Exception as e:  # one broken channel must not block the others
            log.warning("alert channel %s failed: %s", ch.id, e)
            errors.append(f"channel {ch.id} ({ch.kind.value}): {e}")
    return errors
