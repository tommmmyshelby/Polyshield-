"""Celery tasks: the jobs that background workers run."""

import logging
from datetime import timedelta

from celery import shared_task
from flask import current_app
from sqlalchemy.exc import OperationalError

from polyshield.extensions import db
from polyshield.models import Analysis, AnalysisStatus, StageStatus
from polyshield.models.common import as_utc, utcnow
from polyshield.pipeline import runner

log = logging.getLogger(__name__)


@shared_task(
    name="polyshield.run_analysis",
    # A brief database outage is retried with growing waits instead of failing the analysis.
    autoretry_for=(OperationalError,),
    retry_backoff=True,
    max_retries=5,
)
def run_analysis(analysis_id: int) -> None:
    try:
        runner.run_analysis(analysis_id)
    finally:
        db.session.remove()


@shared_task(name="polyshield.reap_stuck_analyses")
def reap_stuck_analyses() -> dict:
    """Find analyses that are stuck and deal with them (runs every 5 minutes).

    - RUNNING for too long: the worker died or hung. Mark it FAILED with a reason.
    - QUEUED for a while: the job may have been lost. Hand it to the workers again
      (safe, because running the same analysis twice is harmless).
    - QUEUED for hours: give up and mark it FAILED.
    """
    config = current_app.config
    now = utcnow()
    counts = {"failed_running": 0, "requeued": 0, "failed_queued": 0}

    stuck_running = db.session.query(Analysis).filter(
        Analysis.status == AnalysisStatus.RUNNING,
        Analysis.started_at < now - timedelta(minutes=config["STUCK_RUNNING_MINUTES"]),
    )
    for analysis in stuck_running:
        _mark_failed(analysis, "The analysis stopped responding and was cancelled.", now)
        counts["failed_running"] += 1

    queued = db.session.query(Analysis).filter(
        Analysis.status == AnalysisStatus.QUEUED,
        Analysis.created_at < now - timedelta(minutes=config["REQUEUE_AFTER_MINUTES"]),
    )
    give_up_before = now - timedelta(hours=config["QUEUED_GIVE_UP_HOURS"])
    requeue_ids = []
    for analysis in queued:
        if as_utc(analysis.created_at) < give_up_before:
            _mark_failed(analysis, "No worker picked up the analysis in time.", now)
            counts["failed_queued"] += 1
        else:
            requeue_ids.append(analysis.id)
    db.session.commit()

    from polyshield.pipeline.dispatch import enqueue_analysis

    for analysis_id in requeue_ids:
        enqueue_analysis(analysis_id)
        counts["requeued"] += 1

    if any(counts.values()):
        log.warning("Stuck-analysis check: %s", counts)
    db.session.remove()
    return counts


def _mark_failed(analysis: Analysis, message: str, now) -> None:
    analysis.status = AnalysisStatus.FAILED
    analysis.error = message
    analysis.finished_at = now
    for stage in analysis.stages:
        if stage.status == StageStatus.RUNNING:
            stage.status = StageStatus.FAILED
            stage.error = message
            stage.finished_at = now
    db.session.flush()
