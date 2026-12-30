import hashlib

import pytest
from sqlalchemy.exc import IntegrityError

from polyshield.models import (
    Analysis,
    AnalysisStatus,
    AuditEvent,
    Role,
    Sample,
    StageResult,
    StageStatus,
    User,
)
from polyshield.version import ENGINE_VERSION

SHA = hashlib.sha256(b"hello").hexdigest()


def make_user(db, email="Tom@Example.com", username="tommy"):
    user = User(email=email, username=username, password_hash="not-a-real-hash")
    db.session.add(user)
    db.session.commit()
    return user


def make_analysis(db, user, sha=SHA):
    sample = db.session.query(Sample).filter_by(sha256=sha).one_or_none()
    if sample is None:
        sample = Sample(sha256=sha, size=5, stored_path=f"{sha[:2]}/{sha[2:4]}/{sha}")
        db.session.add(sample)
    analysis = Analysis(
        user=user,
        sample=sample,
        original_filename="photo.jpg",
        declared_ext=".jpg",
        engine_version=ENGINE_VERSION,
    )
    db.session.add(analysis)
    db.session.commit()
    return analysis


def test_user_defaults_and_email_normalised(db):
    user = make_user(db)
    assert user.email == "tom@example.com"
    assert user.role == Role.ANALYST
    assert user.is_admin is False
    assert user.is_verified is False
    assert user.session_version == 1
    assert user.created_at is not None


def test_email_must_be_unique_ignoring_case(db):
    make_user(db)
    with pytest.raises(IntegrityError):
        make_user(db, email="TOM@example.com", username="other")


def test_sample_rejects_invalid_hash(db):
    with pytest.raises(ValueError):
        Sample(sha256="not-a-hash", size=1, stored_path="x")


def test_same_file_from_two_users_is_stored_once(db):
    alice = make_user(db, "alice@example.com", "alice")
    bob = make_user(db, "bob@example.com", "bob")
    a1 = make_analysis(db, alice)
    a2 = make_analysis(db, bob)
    assert db.session.query(Sample).count() == 1
    assert a1.sample_id == a2.sample_id
    assert a1.id != a2.id  # each user still has a private analysis


def test_analysis_defaults_and_public_id(db):
    analysis = make_analysis(db, make_user(db))
    assert analysis.status == AnalysisStatus.QUEUED
    assert analysis.verdict is None
    assert analysis.public_id == f"PS-{analysis.id:06d}"
    assert Analysis.id_from_public_id(analysis.public_id) == analysis.id
    assert Analysis.id_from_public_id("PS-12") is None
    assert Analysis.id_from_public_id("../etc/passwd") is None


def test_stage_result_stores_json_and_is_unique_per_stage(db):
    analysis = make_analysis(db, make_user(db))
    stage = StageResult(
        analysis=analysis,
        stage="intake",
        engine_version=ENGINE_VERSION,
        status=StageStatus.COMPLETED,
        result={"size": 5, "signatures": ["JPEG"]},
    )
    db.session.add(stage)
    db.session.commit()
    assert analysis.stages[0].result["signatures"] == ["JPEG"]

    db.session.add(StageResult(analysis=analysis, stage="intake", engine_version=ENGINE_VERSION))
    with pytest.raises(IntegrityError):
        db.session.commit()


def test_deleting_analysis_deletes_its_stage_results(db):
    analysis = make_analysis(db, make_user(db))
    db.session.add(StageResult(analysis=analysis, stage="intake", engine_version="x"))
    db.session.commit()
    db.session.delete(analysis)
    db.session.commit()
    assert db.session.query(StageResult).count() == 0


def test_audit_event(db):
    user = make_user(db)
    db.session.add(AuditEvent(user_id=user.id, event="login_ok", ip="127.0.0.1"))
    db.session.commit()
    assert db.session.query(AuditEvent).one().event == "login_ok"
