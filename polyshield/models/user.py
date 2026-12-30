"""User accounts."""

import enum
from datetime import datetime

from flask_login import UserMixin
from sqlalchemy import Boolean, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from polyshield.extensions import db
from polyshield.models.common import UTCDateTime, as_utc, enum_column, utcnow


class Role(enum.Enum):
    ANALYST = "analyst"  # default for everyone who registers
    ADMIN = "admin"  # created with a command; sees all analyses, no quotas


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[Role] = mapped_column(enum_column(Role), default=Role.ANALYST)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False)

    # Raised on password change so every existing login session stops working.
    session_version: Mapped[int] = mapped_column(Integer, default=1)

    # Brute-force protection
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    analyses = relationship("Analysis", back_populates="user", lazy="dynamic")

    @validates("email")
    def _normalise_email(self, _key, value: str) -> str:
        # Emails are compared case-insensitively, so store them in one form.
        return value.strip().lower()

    @validates("username")
    def _normalise_username(self, _key, value: str) -> str:
        return value.strip()

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    def get_id(self) -> str:
        """Value stored in the login cookie: "<user id>:<session version>".

        Raising session_version (on password reset) makes every old cookie
        point at a version that no longer matches, so those sessions end.
        """
        return f"{self.id}:{self.session_version}"

    def is_locked(self, now: datetime | None = None) -> bool:
        locked_until = as_utc(self.locked_until)
        return locked_until is not None and locked_until > (now or utcnow())

    def __repr__(self) -> str:
        return f"<User {self.username}>"
