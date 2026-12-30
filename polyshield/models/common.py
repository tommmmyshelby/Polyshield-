"""Shared column types and helpers for the models."""

import enum
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Enum
from sqlalchemy.dialects.postgresql import JSONB

# JSON column: JSONB on PostgreSQL (indexed, compact), plain JSON on SQLite (tests).
JSONType = JSON().with_variant(JSONB(), "postgresql")

# All timestamps are stored in UTC with the time zone attached; the interface
# converts to IST for display.
UTCDateTime = DateTime(timezone=True)


def utcnow() -> datetime:
    return datetime.now(UTC)


def as_utc(value: datetime | None) -> datetime | None:
    """Return the datetime with UTC attached.

    PostgreSQL gives back time-zone-aware values, but SQLite (used in tests)
    drops the zone. Normalising here lets comparisons work on both.
    """
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=UTC)


def enum_column(enum_cls: type[enum.Enum]) -> Enum:
    """Store an Enum as its text value in a VARCHAR with a CHECK constraint.

    Using text instead of a native PostgreSQL ENUM type means adding a new value
    later is a simple migration rather than an ALTER TYPE.
    """
    return Enum(
        enum_cls,
        native_enum=False,
        length=32,
        values_callable=lambda members: [m.value for m in members],
        validate_strings=True,
        create_constraint=True,
        name=enum_cls.__name__.lower(),
    )
