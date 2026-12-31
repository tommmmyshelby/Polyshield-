"""Turning an uploaded file into an Analysis record.

Steps, in order:
1. Lock the user's row and check the daily quota (the lock stops two uploads
   at the same instant from both slipping under the limit).
2. Stream the file into quarantine while hashing it.
3. Find or create the Sample for that hash (one per unique content).
4. Create the user's own Analysis. If this exact content was already fully
   analysed by the *same engine version*, copy those results instead of
   analysing it again; otherwise queue it for the pipeline.
"""

from flask import current_app
from sqlalchemy.exc import IntegrityError
from werkzeug.datastructures import FileStorage

from polyshield.extensions import db
from polyshield.intake.metadata import clean_filename, declared_extension, declared_mime
from polyshield.intake.quotas import QuotaStatus, static_quota
from polyshield.intake.storage import QuarantineStore, StoredFile
from polyshield.models import Analysis, AnalysisStatus, Sample, StageResult, User
from polyshield.models.common import utcnow
from polyshield.security import audit
from polyshield.version import ENGINE_VERSION


class QuotaExceededError(Exception):
    def __init__(self, status: QuotaStatus):
        super().__init__("Daily analysis limit reached.")
        self.status = status


def quarantine_store() -> QuarantineStore:
    return QuarantineStore(
        current_app.config["QUARANTINE_DIR"], current_app.config["MAX_CONTENT_LENGTH"]
    )


def submit_file(user: User, upload: FileStorage) -> Analysis:
    # 1. Quota, checked while holding a row lock on the user (PostgreSQL;
    #    SQLite has no row locks but runs one writer at a time anyway).
    db.session.query(User).filter_by(id=user.id).with_for_update().one()
    quota = static_quota(user)
    if quota.exceeded:
        db.session.rollback()
        raise QuotaExceededError(quota)

    # 2. Store the bytes.
    try:
        stored = quarantine_store().save_stream(upload.stream)
    except Exception:
        db.session.rollback()  # release the lock before reporting the problem
        raise

    # 3. One Sample per unique content.
    sample = _get_or_create_sample(stored)

    # 4. The user's own analysis.
    filename = clean_filename(upload.filename)
    analysis = Analysis(
        user_id=user.id,
        sample_id=sample.id,
        original_filename=filename,
        declared_ext=declared_extension(filename),
        declared_mime=declared_mime(upload.mimetype),
        engine_version=ENGINE_VERSION,
    )
    db.session.add(analysis)
    db.session.flush()

    previous = _reusable_analysis(sample, exclude_id=analysis.id)
    if previous is not None:
        _copy_results(previous, analysis)

    audit(
        "upload",
        user,
        analysis=analysis.public_id,
        sha256=stored.sha256,
        size=stored.size,
        reused=previous.public_id if previous else None,
    )
    db.session.commit()

    if analysis.status == AnalysisStatus.QUEUED:
        from polyshield.pipeline.dispatch import enqueue_analysis

        enqueue_analysis(analysis.id)
        db.session.refresh(analysis)  # show the current status (a worker may already be on it)
    return analysis


def _get_or_create_sample(stored: StoredFile) -> Sample:
    sample = db.session.query(Sample).filter_by(sha256=stored.sha256).one_or_none()
    if sample is not None:
        return sample
    try:
        with db.session.begin_nested():  # savepoint: undo just this if another upload won
            sample = Sample(sha256=stored.sha256, size=stored.size, stored_path=stored.rel_path)
            db.session.add(sample)
        return sample
    except IntegrityError:
        # The same file was uploaded by someone else at the same moment.
        return db.session.query(Sample).filter_by(sha256=stored.sha256).one()


def _reusable_analysis(sample: Sample, exclude_id: int) -> Analysis | None:
    """The newest completed analysis of this content made with the current engine."""
    return (
        db.session.query(Analysis)
        .filter(
            Analysis.sample_id == sample.id,
            Analysis.id != exclude_id,
            Analysis.status == AnalysisStatus.COMPLETED,
            Analysis.engine_version == ENGINE_VERSION,
        )
        .order_by(Analysis.finished_at.desc())
        .first()
    )


def _copy_results(source: Analysis, target: Analysis) -> None:
    for stage in source.stages:
        db.session.add(
            StageResult(
                analysis_id=target.id,
                stage=stage.stage,
                engine_version=stage.engine_version,
                status=stage.status,
                result=stage.result,
                error=stage.error,
                started_at=stage.started_at,
                finished_at=stage.finished_at,
            )
        )
    now = utcnow()
    target.status = AnalysisStatus.COMPLETED
    target.verdict = source.verdict
    target.reused_from_id = source.id
    target.started_at = now
    target.finished_at = now
