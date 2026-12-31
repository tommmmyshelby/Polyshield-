"""Analyses (one per upload) and the results of each pipeline stage."""

import enum
import re
from datetime import datetime

from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from polyshield.extensions import db
from polyshield.models.common import JSONType, UTCDateTime, enum_column, utcnow

PUBLIC_ID_PATTERN = re.compile(r"^PS-(\d{6,})$")


class AnalysisStatus(enum.Enum):
    QUEUED = "queued"  # saved and waiting for a worker
    RUNNING = "running"  # a worker is processing it
    COMPLETED = "completed"  # every required stage finished
    FAILED = "failed"  # a stage failed; never reported as benign


class Verdict(enum.Enum):
    BENIGN_CANDIDATE = "benign_candidate"  # low risk, not a guarantee of safety
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNDETERMINED = "undetermined"  # evidence insufficient to decide


class StageStatus(enum.Enum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"  # e.g. sandbox not needed, or sandbox quota reached


class Analysis(db.Model):
    __tablename__ = "analyses"
    # Speeds up "how many analyses did this user start today?" (quota checks).
    __table_args__ = (Index("ix_analyses_user_created", "user_id", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    sample_id: Mapped[int] = mapped_column(ForeignKey("samples.id"), index=True)

    # What the uploader claimed. Recorded as evidence, never trusted.
    original_filename: Mapped[str] = mapped_column(String(255))
    declared_ext: Mapped[str | None] = mapped_column(String(32), default=None)
    declared_mime: Mapped[str | None] = mapped_column(String(128), default=None)

    status: Mapped[AnalysisStatus] = mapped_column(
        enum_column(AnalysisStatus), default=AnalysisStatus.QUEUED, index=True
    )
    current_stage: Mapped[str | None] = mapped_column(String(32), default=None)
    verdict: Mapped[Verdict | None] = mapped_column(enum_column(Verdict), default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    engine_version: Mapped[str] = mapped_column(String(32))
    # Set when results were copied from an earlier analysis of identical content
    # made with the same engine version, instead of analysing it again.
    reused_from_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="SET NULL"), default=None
    )

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    user = relationship("User", back_populates="analyses")
    sample = relationship("Sample", back_populates="analyses")
    stages = relationship(
        "StageResult",
        back_populates="analysis",
        cascade="all, delete-orphan",
        order_by="StageResult.id",
    )

    @property
    def public_id(self) -> str:
        """Human-friendly id shown to users, e.g. PS-000123."""
        return f"PS-{self.id:06d}"

    @staticmethod
    def id_from_public_id(public_id: str) -> int | None:
        match = PUBLIC_ID_PATTERN.match(public_id or "")
        return int(match.group(1)) if match else None

    def __repr__(self) -> str:
        return f"<Analysis {self.public_id} {self.status.value}>"


class StageResult(db.Model):
    """The saved output of one pipeline stage for one analysis.

    Each stage writes its row before the next stage starts, so an interrupted
    analysis can be inspected and resumed from the last completed stage.
    """

    __tablename__ = "stage_results"
    __table_args__ = (UniqueConstraint("analysis_id", "stage"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True
    )
    stage: Mapped[str] = mapped_column(String(32))
    engine_version: Mapped[str] = mapped_column(String(32))
    status: Mapped[StageStatus] = mapped_column(
        enum_column(StageStatus), default=StageStatus.RUNNING
    )
    result: Mapped[dict | None] = mapped_column(JSONType, default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    analysis = relationship("Analysis", back_populates="stages")

    def __repr__(self) -> str:
        return f"<StageResult {self.stage} {self.status.value}>"
