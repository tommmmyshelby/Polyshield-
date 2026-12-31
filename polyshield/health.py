"""Health checks for the services Polyshield depends on."""

import logging

import redis
from flask import current_app
from sqlalchemy import text

from polyshield.extensions import db

log = logging.getLogger(__name__)


def check_database() -> dict:
    try:
        db.session.execute(text("SELECT 1"))
        return {"ok": True}
    except Exception as exc:
        log.warning("Database health check failed: %s", exc)
        return {"ok": False, "error": "database unreachable"}


def check_redis() -> dict:
    try:
        client = redis.Redis.from_url(current_app.config["REDIS_URL"], socket_timeout=1)
        client.ping()
        return {"ok": True}
    except Exception as exc:
        log.warning("Redis health check failed: %s", exc)
        return {"ok": False, "error": "redis unreachable"}


def check_workers() -> dict:
    celery_app = current_app.extensions["celery"]
    if celery_app.conf.task_always_eager:
        return {"ok": True, "workers": [], "note": "jobs run inline (testing)"}
    try:
        replies = celery_app.control.ping(timeout=1.0) or []
        workers = sorted(name for reply in replies for name in reply)
        return {"ok": bool(workers), "workers": workers}
    except Exception as exc:
        log.warning("Worker health check failed: %s", exc)
        return {"ok": False, "workers": [], "error": "could not reach workers"}


def run_checks() -> dict:
    return {"database": check_database(), "redis": check_redis(), "workers": check_workers()}
