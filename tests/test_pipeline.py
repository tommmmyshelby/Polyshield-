import io
import os
from datetime import timedelta

import pytest

from polyshield.models import Analysis, AnalysisStatus, Role, StageResult, StageStatus, Verdict
from polyshield.models.common import utcnow
from polyshield.pipeline import runner
from polyshield.pipeline.isolation import IsolationError, Limits, run_isolated
from polyshield.pipeline.stages import PIPELINE, Stage
from polyshield.pipeline.tasks import reap_stuck_analyses
from polyshield.version import ENGINE_VERSION

DATA = b"%PDF-1.7\n" + b"polyshield pipeline test " * 20 + b"\n%%EOF"
QUICK = Limits(memory_mb=512, cpu_seconds=3, wall_seconds=4, max_output_mb=1)


def upload(client, content=DATA):
    return client.post(
        "/api/analyses",
        data={"file": (io.BytesIO(content), "report.pdf", "application/pdf")},
        content_type="multipart/form-data",
    )


def selftest(name):
    return Stage(name=name, analyser=f"selftest:{name}")


# --- The isolated child process ---------------------------------------------------


def test_isolated_analyser_returns_result(tmp_path):
    sample = tmp_path / "s.bin"
    sample.write_bytes(DATA)
    result = run_isolated("intake:analyse", str(sample), QUICK)
    assert result["size"] == len(DATA)
    assert result["head_hex"].startswith("25 50 44 46")  # "%PDF"


def test_hanging_analyser_is_stopped_by_the_wall_clock(tmp_path):
    with pytest.raises(IsolationError, match="longer than 4 seconds"):
        run_isolated("selftest:hang", str(tmp_path), QUICK)


def test_cpu_hog_is_stopped_by_the_cpu_limit(tmp_path):
    limits = Limits(memory_mb=512, cpu_seconds=1, wall_seconds=10, max_output_mb=1)
    with pytest.raises(IsolationError, match="CPU|killed"):
        run_isolated("selftest:burn_cpu", str(tmp_path), limits)


def test_memory_bomb_is_stopped_by_the_memory_limit(tmp_path):
    with pytest.raises(IsolationError, match="memory"):
        run_isolated("selftest:eat_memory", str(tmp_path), QUICK)


def test_analyser_cannot_write_files(tmp_path):
    with pytest.raises(IsolationError, match="File too large|Errno 27"):
        run_isolated("selftest:write_file", str(tmp_path), QUICK)


def test_analyser_crash_is_reported_not_raised(tmp_path):
    with pytest.raises(IsolationError, match="RuntimeError: parser crashed"):
        run_isolated("selftest:crash", str(tmp_path), QUICK)


def test_oversized_output_is_refused(tmp_path):
    with pytest.raises(IsolationError, match="more than 1 MB"):
        run_isolated("selftest:huge_output", str(tmp_path), QUICK)


@pytest.mark.parametrize("bad", ["os:system", "../x:y", "intake:analyse;rm", "Intake:analyse"])
def test_only_polyshield_stage_analysers_can_run(tmp_path, bad):
    with pytest.raises(IsolationError):
        run_isolated(bad, str(tmp_path), QUICK)


# --- Running an analysis ---------------------------------------------------------


def test_upload_runs_through_the_pipeline(client, db, verified_user):
    body = upload(client).get_json()
    assert body["status"] == "completed"
    detail = client.get(body["url"]).get_json()
    assert detail["verdict"] == "undetermined"  # no detection stages yet: never a fake "benign"
    intake = detail["stages"][0]
    assert intake["stage"] == "intake" and intake["status"] == "completed"
    assert intake["result"]["size"] == len(DATA)
    assert intake["engine_version"] == ENGINE_VERSION


def test_tampered_quarantine_file_fails_the_integrity_check(
    app, client, db, verified_user, monkeypatch
):
    from polyshield.pipeline import dispatch

    monkeypatch.setattr(dispatch, "enqueue_analysis", lambda analysis_id: None)
    upload(client)
    analysis = db.session.get(Analysis, 1)
    path = app.config["QUARANTINE_DIR"] / analysis.sample.stored_path
    os.chmod(path, 0o600)
    path.write_bytes(b"swapped content")

    runner.run_analysis(analysis.id)
    db.session.refresh(analysis)
    assert analysis.status == AnalysisStatus.FAILED
    assert analysis.verdict is None
    assert "Integrity check failed" in analysis.error


def test_a_failing_stage_fails_the_analysis_and_stops_later_stages(
    client, db, verified_user, monkeypatch
):
    from polyshield.pipeline import dispatch

    monkeypatch.setattr(dispatch, "enqueue_analysis", lambda analysis_id: None)
    upload(client)
    runner.run_analysis(1, pipeline=[selftest("crash"), selftest("ok")])

    analysis = db.session.get(Analysis, 1)
    db.session.refresh(analysis)
    assert analysis.status == AnalysisStatus.FAILED
    assert "parser crashed" in analysis.error
    stages = {s.stage: s.status for s in analysis.stages}
    assert stages == {"crash": StageStatus.FAILED}  # "ok" never ran


def test_completed_stages_are_not_repeated_after_a_crash(client, db, verified_user, monkeypatch):
    from polyshield.pipeline import dispatch

    monkeypatch.setattr(dispatch, "enqueue_analysis", lambda analysis_id: None)
    upload(client)
    # Simulate an earlier attempt that finished "intake" and then the worker died.
    db.session.add(
        StageResult(
            analysis_id=1,
            stage="intake",
            engine_version=ENGINE_VERSION,
            status=StageStatus.COMPLETED,
            result={"from": "earlier attempt"},
        )
    )
    db.session.commit()

    runner.run_analysis(1, pipeline=[*PIPELINE, selftest("ok")])
    analysis = db.session.get(Analysis, 1)
    db.session.refresh(analysis)
    results = {s.stage: s.result for s in analysis.stages}
    assert results["intake"] == {"from": "earlier attempt"}  # kept, not redone
    assert results["ok"]["ok"] is True
    assert analysis.status == AnalysisStatus.COMPLETED


def test_a_duplicate_job_for_a_finished_analysis_does_nothing(client, db, verified_user):
    upload(client)
    analysis = db.session.get(Analysis, 1)
    finished_at = analysis.finished_at
    runner.run_analysis(1, pipeline=[selftest("crash")])  # would fail if it ran
    db.session.refresh(analysis)
    assert analysis.status == AnalysisStatus.COMPLETED
    assert analysis.finished_at == finished_at


# --- Stuck-job checker --------------------------------------------------------------


def make_analysis(db, user, status, age_minutes, started_minutes=None):
    from polyshield.models import Sample

    now = utcnow()
    analysis = Analysis(
        user_id=user.id,
        sample=Sample(sha256=f"{age_minutes:064x}", size=1, stored_path="x"),
        original_filename="x",
        engine_version=ENGINE_VERSION,
        status=status,
        created_at=now - timedelta(minutes=age_minutes),
        started_at=now - timedelta(minutes=started_minutes) if started_minutes else None,
    )
    db.session.add(analysis)
    db.session.commit()
    return analysis


def test_reaper_fails_analyses_stuck_running(db, make_user):
    user = make_user()
    stuck = make_analysis(db, user, AnalysisStatus.RUNNING, age_minutes=60, started_minutes=45)
    db.session.add(StageResult(analysis=stuck, stage="intake", engine_version="x"))
    fresh = make_analysis(db, user, AnalysisStatus.RUNNING, age_minutes=3, started_minutes=2)
    db.session.commit()

    counts = reap_stuck_analyses()
    assert counts["failed_running"] == 1
    db.session.refresh(stuck)
    db.session.refresh(fresh)
    assert stuck.status == AnalysisStatus.FAILED and "stopped responding" in stuck.error
    assert stuck.stages[0].status == StageStatus.FAILED
    assert fresh.status == AnalysisStatus.RUNNING


def test_reaper_requeues_or_gives_up_on_waiting_analyses(db, make_user, monkeypatch):
    from polyshield.pipeline import dispatch

    requeued = []
    monkeypatch.setattr(dispatch, "enqueue_analysis", requeued.append)
    user = make_user()
    waiting = make_analysis(db, user, AnalysisStatus.QUEUED, age_minutes=40)
    ancient = make_analysis(db, user, AnalysisStatus.QUEUED, age_minutes=8 * 60)
    recent = make_analysis(db, user, AnalysisStatus.QUEUED, age_minutes=5)

    counts = reap_stuck_analyses()
    assert requeued == [waiting.id]
    assert counts == {"failed_running": 0, "requeued": 1, "failed_queued": 1}
    db.session.refresh(ancient)
    db.session.refresh(recent)
    assert ancient.status == AnalysisStatus.FAILED
    assert recent.status == AnalysisStatus.QUEUED


# --- Health check ------------------------------------------------------------------


def test_health_hides_details_from_the_public(client, monkeypatch):
    from polyshield import health

    monkeypatch.setattr(health, "check_redis", lambda: {"ok": True})
    body = client.get("/api/health").get_json()
    assert body["status"] == "ok"
    assert "checks" not in body


def test_health_reports_a_down_service_to_admins(client, make_user, login, monkeypatch):
    from polyshield import health

    monkeypatch.setattr(health, "check_redis", lambda: {"ok": False, "error": "redis unreachable"})
    make_user(role=Role.ADMIN, is_verified=True)
    login()
    response = client.get("/api/health")
    assert response.status_code == 503
    body = response.get_json()
    assert body["status"] == "degraded"
    assert body["checks"]["redis"]["ok"] is False
    assert body["checks"]["database"]["ok"] is True


def test_verdict_values_never_default_to_benign():
    assert Verdict.UNDETERMINED.value == "undetermined"
