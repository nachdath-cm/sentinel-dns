"""Celery app. Run `celery -A sentinel.worker worker` and `celery -A sentinel.worker beat`."""
from celery import Celery

from sentinel.config import get_settings
from sentinel.db import SessionLocal, init_db

settings = get_settings()
app = Celery("sentinel", broker=settings.redis_url, backend=settings.redis_url)
app.conf.update(
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=900,
    beat_schedule={
        "schedule-due-monitors": {
            "task": "sentinel.worker.schedule_due",
            "schedule": float(settings.scheduler_tick_seconds),
        },
    },
)


@app.on_after_configure.connect
def _setup(**_):
    init_db()


@app.task
def schedule_due() -> int:
    from sentinel.engine import due_monitor_ids

    with SessionLocal() as db:
        ids = due_monitor_ids(db)
    for mid in ids:
        # Lock per monitor so a slow run is not enqueued twice by the next tick.
        if _lock(mid):
            run_monitor_task.delay(mid)
    return len(ids)


@app.task
def run_monitor_task(monitor_id: int) -> int:
    from sentinel.engine import run_monitor

    try:
        with SessionLocal() as db:
            return len(run_monitor(db, monitor_id))
    finally:
        _unlock(monitor_id)


def _redis():
    import redis

    return redis.Redis.from_url(settings.redis_url)


def _lock(mid: int) -> bool:
    return bool(_redis().set(f"sentinel:lock:monitor:{mid}", 1, nx=True, ex=900))


def _unlock(mid: int) -> None:
    _redis().delete(f"sentinel:lock:monitor:{mid}")
