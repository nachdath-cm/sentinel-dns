import enum
import hashlib
import secrets
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Enum, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinel.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_api_key() -> str:
    return "snt_" + secrets.token_urlsafe(32)


class MonitorKind(str, enum.Enum):
    domain = "domain"
    email = "email"


class ChannelKind(str, enum.Enum):
    email = "email"
    telegram = "telegram"
    webhook = "webhook"


class Severity(str, enum.Enum):
    info = "info"
    warning = "warning"
    critical = "critical"


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    plan: Mapped[str] = mapped_column(String(32), default="free")
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    stripe_customer_id: Mapped[str | None] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    monitors: Mapped[list["Monitor"]] = relationship(back_populates="tenant", cascade="all, delete-orphan")
    channels: Mapped[list["AlertChannel"]] = relationship(back_populates="tenant", cascade="all, delete-orphan")


class Monitor(Base):
    __tablename__ = "monitors"
    __table_args__ = (UniqueConstraint("tenant_id", "kind", "target"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    kind: Mapped[MonitorKind] = mapped_column(Enum(MonitorKind))
    target: Mapped[str] = mapped_column(String(253))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(1000))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    tenant: Mapped[Tenant] = relationship(back_populates="monitors")
    findings: Mapped[list["Finding"]] = relationship(back_populates="monitor", cascade="all, delete-orphan")
    snapshots: Mapped[list["Snapshot"]] = relationship(back_populates="monitor", cascade="all, delete-orphan")


class AlertChannel(Base):
    __tablename__ = "alert_channels"

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    kind: Mapped[ChannelKind] = mapped_column(Enum(ChannelKind))
    # email: {"to": "..."} | telegram: {"chat_id": "..."} | webhook: {"url": "...", "secret": "..."}
    config: Mapped[dict] = mapped_column(JSON)
    min_severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.warning)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    tenant: Mapped[Tenant] = relationship(back_populates="channels")


class Finding(Base):
    """One deduplicated issue. `fingerprint` makes re-detections idempotent."""

    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("monitor_id", "fingerprint"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("monitors.id", ondelete="CASCADE"), index=True)
    check: Mapped[str] = mapped_column(String(32))
    fingerprint: Mapped[str] = mapped_column(String(64))
    severity: Mapped[Severity] = mapped_column(Enum(Severity))
    title: Mapped[str] = mapped_column(String(500))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    alerted: Mapped[bool] = mapped_column(Boolean, default=False)

    monitor: Mapped[Monitor] = relationship(back_populates="findings")


class Snapshot(Base):
    """Last known state per (monitor, check), used for diff-based checks such as DNS."""

    __tablename__ = "snapshots"
    __table_args__ = (UniqueConstraint("monitor_id", "check"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("monitors.id", ondelete="CASCADE"))
    check: Mapped[str] = mapped_column(String(32))
    state: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    monitor: Mapped[Monitor] = relationship(back_populates="snapshots")
