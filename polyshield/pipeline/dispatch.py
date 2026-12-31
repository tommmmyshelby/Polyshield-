"""Handing an analysis to the background workers.

Commit 4 only records that the analysis is waiting. Commit 5 replaces this
with a Celery task, so the upload code does not need to change.
"""

from flask import current_app


def enqueue_analysis(analysis_id: int) -> None:
    current_app.logger.info("Analysis %s is queued (workers arrive in commit 5).", analysis_id)
