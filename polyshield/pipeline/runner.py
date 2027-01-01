"""Running an analysis through the pipeline stages.

Reliability rules:
- Each stage saves its result (or its failure) before the next stage starts.
- Stages already completed by the current engine version are skipped, so a
  job that is redelivered after a crash continues where it stopped.
- A job for an analysis that is already completed or failed does nothing, so
  delivering the same job twice is harmless.
- Any stage failure marks the whole analysis as FAILED with the reason. A
  failure never turns into a benign verdict.
"""

import logging

from flask import current_app

from polyshield.extensions import db
from polyshield.intake.service import quarantine_store
from polyshield.models import Analysis, AnalysisStatus, StageResult, StageStatus, Verdict
from polyshield.models.common import utcnow
from polyshield.pipeline.isolation import IsolationError, Limits, run_isolated
from polyshield.pipeline.stages import PIPELINE, Stage
from polyshield.version import ENGINE_VERSION

log = logging.getLogger(__name__)

FINISHED = {AnalysisStatus.COMPLETED, AnalysisStatus.FAILED}


class StageFailed(Exception):
    pass


def isolation_limits() -> Limits:
    config = current_app.config
    return Limits(
        memory_mb=config["ISOLATION_MEMORY_MB"],
        cpu_seconds=config["ISOLATION_CPU_SECONDS"],
        wall_seconds=config["ISOLATION_WALL_SECONDS"],
        max_output_mb=config["ISOLATION_MAX_OUTPUT_MB"],
    )


def run_analysis(analysis_id: int, pipeline: list[Stage] | None = None) -> None:
    pipeline = PIPELINE if pipeline is None else pipeline
    analysis = db.session.get(Analysis, analysis_id)
    if analysis is None or analysis.status in FINISHED:
        return  # deleted, or a duplicate delivery of a finished job

    analysis.status = AnalysisStatus.RUNNING
    analysis.started_at = analysis.started_at or utcnow()
    analysis.error = None
    db.session.commit()

    sample = {
        "sha256": analysis.sample.sha256,
        "size": analysis.sample.size,
        "path": str(quarantine_store().path_for(analysis.sample.stored_path)),
        # What the uploader claimed: passed to stages as evidence to check.
        "context": {
            "declared_ext": analysis.declared_ext,
            "declared_mime": analysis.declared_mime,
        },
    }

    previous: dict[str, dict] = {}  # results of earlier stages, given to later ones
    for stage in pipeline:
        record = _stage_record(analysis, stage.name)
        if record.status == StageStatus.COMPLETED and record.engine_version == ENGINE_VERSION:
            previous[stage.name] = record.result or {}
            continue  # done in an earlier attempt: resume after it

        record.status = StageStatus.RUNNING
        record.engine_version = ENGINE_VERSION
        record.started_at = utcnow()
        record.finished_at = None
        record.error = None
        analysis.current_stage = stage.name
        db.session.commit()  # the progress page can now show this stage

        try:
            result = _execute(
                stage, {**sample, "context": {**sample["context"], "previous": previous}}
            )
        except StageFailed as exc:
            _fail(analysis, record, str(exc))
            return
        except Exception:
            log.exception("Stage %s crashed for analysis %s", stage.name, analysis.public_id)
            _fail(analysis, record, "An internal error occurred in this stage.")
            return

        record.status = StageStatus.COMPLETED
        record.result = result
        record.finished_at = utcnow()
        db.session.commit()
        previous[stage.name] = result

    analysis.status = AnalysisStatus.COMPLETED
    analysis.current_stage = None
    # The detection stages (build steps 2-5) will decide the real verdict.
    # Until they exist, the honest answer is "undetermined".
    analysis.verdict = Verdict.UNDETERMINED
    analysis.finished_at = utcnow()
    db.session.commit()


def _stage_record(analysis: Analysis, name: str) -> StageResult:
    record = (
        db.session.query(StageResult).filter_by(analysis_id=analysis.id, stage=name).one_or_none()
    )
    if record is None:
        record = StageResult(analysis_id=analysis.id, stage=name, engine_version=ENGINE_VERSION)
        db.session.add(record)
    return record


def _execute(stage: Stage, sample: dict) -> dict:
    if stage.isolated:
        try:
            result = run_isolated(
                stage.analyser, sample["path"], isolation_limits(), sample["context"]
            )
        except IsolationError as exc:
            raise StageFailed(str(exc)) from None
    else:
        import importlib

        module_name, function_name = stage.analyser.split(":")
        module = importlib.import_module(f"polyshield.pipeline.stages.{module_name}")
        result = getattr(module, function_name)(sample["path"], sample["context"])

    if stage.check is not None:
        problem = stage.check(result, sample)
        if problem:
            raise StageFailed(problem)
    return result


def _fail(analysis: Analysis, record: StageResult, message: str) -> None:
    now = utcnow()
    record.status = StageStatus.FAILED
    record.error = message
    record.finished_at = now
    analysis.status = AnalysisStatus.FAILED
    analysis.error = f"Stage '{record.stage}' failed: {message}"
    analysis.finished_at = now
    db.session.commit()
