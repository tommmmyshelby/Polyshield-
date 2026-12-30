"""Samples: one row per unique file content, identified by its SHA-256 hash.

If several users upload the same file, it is stored once and has one Sample
row; each upload gets its own private Analysis row pointing at it.
"""

from datetime import datetime

from sqlalchemy import BigInteger, String
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from polyshield.extensions import db
from polyshield.models.common import UTCDateTime, utcnow


class Sample(db.Model):
    __tablename__ = "samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    size: Mapped[int] = mapped_column(BigInteger)
    # Path inside the quarantine directory, derived from the hash (never the user's filename).
    stored_path: Mapped[str] = mapped_column(String(255))
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    analyses = relationship("Analysis", back_populates="sample", lazy="dynamic")

    @validates("sha256")
    def _check_sha256(self, _key, value: str) -> str:
        value = value.lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("sha256 must be 64 hexadecimal characters")
        return value

    def __repr__(self) -> str:
        return f"<Sample {self.sha256[:12]}…>"
