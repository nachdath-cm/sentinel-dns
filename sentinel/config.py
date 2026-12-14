from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./sentinel.db"
    redis_url: str = "redis://localhost:6379/0"

    # Have I Been Pwned (https://haveibeenpwned.com/API/Key)
    hibp_api_key: str = ""
    hibp_user_agent: str = "sentinel-dns-monitor"

    # Outbound alerts
    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "alerts@sentinel.local"
    smtp_starttls: bool = True
    telegram_bot_token: str = ""

    # Billing (Stripe webhooks). Price IDs map to plans.
    stripe_webhook_secret: str = ""
    stripe_price_pro: str = ""
    stripe_price_business: str = ""

    # Admin token required to create tenants (empty = open signup)
    signup_token: str = ""

    # Scheduler tick: how often beat looks for due monitors
    scheduler_tick_seconds: int = 60
    dnstwist_bin: str = "dnstwist"
    dnstwist_timeout: int = 600
    cert_warn_days: tuple[int, ...] = (30, 14, 7, 1)


@lru_cache
def get_settings() -> Settings:
    return Settings()
