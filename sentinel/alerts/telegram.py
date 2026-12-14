import httpx

from sentinel.alerts import render_text
from sentinel.config import get_settings


def send(config: dict, monitor, findings) -> None:
    token = get_settings().telegram_bot_token
    if not token:
        raise RuntimeError("SENTINEL_TELEGRAM_BOT_TOKEN is not set")
    r = httpx.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={"chat_id": config["chat_id"], "text": render_text(monitor, findings)[:4096],
              "disable_web_page_preview": True},
        timeout=15,
    )
    r.raise_for_status()
