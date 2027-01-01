"""Daily upload limits.

A "day" runs from midnight to midnight in the app's time zone (IST by
default), so limits reset at 00:00 IST. Admins have no limits.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from flask import current_app

from polyshield.extensions import db
from polyshield.models import Analysis, User
from polyshield.models.common import utcnow


@dataclass(frozen=True)
class QuotaStatus:
    limit: int | None  # None means unlimited
    used: int
    resets_at: datetime  # next midnight in the app time zone, as UTC

    @property
    def remaining(self) -> int | None:
        return None if self.limit is None else max(self.limit - self.used, 0)

    @property
    def exceeded(self) -> bool:
        return self.limit is not None and self.used >= self.limit


def _day_window(now: datetime) -> tuple[datetime, datetime]:
    """Today's midnight-to-midnight window in the app time zone, expressed in UTC.

    Converting to UTC matters: stored times are UTC, and some databases
    (SQLite) compare times as plain text without converting time zones.
    """
    zone = ZoneInfo(current_app.config["TIMEZONE"])
    local_now = now.astimezone(zone)
    start = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    return start.astimezone(UTC), (start + timedelta(days=1)).astimezone(UTC)


def static_quota(user: User, now: datetime | None = None) -> QuotaStatus:
    now = now or utcnow()
    start, end = _day_window(now)
    limit = None if user.is_admin else current_app.config["DAILY_STATIC_QUOTA"]
    used = (
        db.session.query(Analysis)
        .filter(Analysis.user_id == user.id, Analysis.created_at >= start)
        .count()
    )
    return QuotaStatus(limit=limit, used=used, resets_at=end)
