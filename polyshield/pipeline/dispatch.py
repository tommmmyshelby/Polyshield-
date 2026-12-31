"""Handing an analysis to the background workers.

The job carries only the analysis id; the worker reads everything else from
the database and the quarantine. If Redis is unreachable the upload still
succeeds: the analysis stays QUEUED and the stuck-job checker hands it to the
workers again later.
"""

import logging

log = logging.getLogger(__name__)


def enqueue_analysis(analysis_id: int) -> None:
    from polyshield.pipeline.tasks import run_analysis

    try:
        run_analysis.apply_async(args=[analysis_id], queue="static")
    except Exception:
        log.exception("Could not queue analysis %s; the stuck-job checker will retry.", analysis_id)
