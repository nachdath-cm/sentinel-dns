import smtplib
from email.message import EmailMessage

from sentinel.alerts import render_text
from sentinel.config import get_settings


def send(config: dict, monitor, findings) -> None:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = config["to"]
    worst = max(findings, key=lambda f: ["info", "warning", "critical"].index(f.severity.value))
    msg["Subject"] = f"[Sentinel][{worst.severity.value}] {monitor.target}: {len(findings)} new finding(s)"
    msg.set_content(render_text(monitor, findings))
    with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20) as smtp:
        if s.smtp_starttls:
            smtp.starttls()
        if s.smtp_user:
            smtp.login(s.smtp_user, s.smtp_password)
        smtp.send_message(msg)
