import hashlib
import io
import os
import stat
from datetime import UTC, datetime, timedelta

import pytest

from polyshield.intake.metadata import clean_filename, declared_extension, declared_mime
from polyshield.intake.quotas import static_quota
from polyshield.intake.storage import EmptyFileError, FileTooLargeError, QuarantineStore
from polyshield.models import (
    Analysis,
    AnalysisStatus,
    AuditEvent,
    Role,
    Sample,
    StageResult,
    StageStatus,
    Verdict,
)
from polyshield.version import ENGINE_VERSION

JPEG_BYTES = b"\xff\xd8\xff\xe0" + b"polyshield test image" * 10 + b"\xff\xd9"


def upload(client, content=JPEG_BYTES, filename="photo.jpg", mimetype="image/jpeg"):
    return client.post(
        "/api/analyses",
        data={"file": (io.BytesIO(content), filename, mimetype)},
        content_type="multipart/form-data",
    )


# --- Quarantine storage -------------------------------------------------------


def test_store_hashes_streams_and_makes_file_read_only(tmp_path):
    store = QuarantineStore(tmp_path / "q", max_bytes=10_000)
    stored = store.save_stream(io.BytesIO(JPEG_BYTES))

    assert stored.sha256 == hashlib.sha256(JPEG_BYTES).hexdigest()
    assert stored.size == len(JPEG_BYTES)
    assert stored.rel_path == f"{stored.sha256[:2]}/{stored.sha256[2:4]}/{stored.sha256}"
    path = store.path_for(stored.rel_path)
    assert path.read_bytes() == JPEG_BYTES
    assert stat.S_IMODE(path.stat().st_mode) == 0o400
    assert list((tmp_path / "q" / ".incoming").iterdir()) == []  # no temp files left


def test_store_keeps_identical_content_once(tmp_path):
    store = QuarantineStore(tmp_path / "q", max_bytes=10_000)
    first = store.save_stream(io.BytesIO(JPEG_BYTES))
    second = store.save_stream(io.BytesIO(JPEG_BYTES))
    assert first.newly_stored and not second.newly_stored
    assert first.rel_path == second.rel_path


def test_store_rejects_empty_and_oversized_files_without_leftovers(tmp_path):
    store = QuarantineStore(tmp_path / "q", max_bytes=10)
    with pytest.raises(EmptyFileError):
        store.save_stream(io.BytesIO(b""))
    with pytest.raises(FileTooLargeError):
        store.save_stream(io.BytesIO(b"x" * 11))
    assert list((tmp_path / "q" / ".incoming").iterdir()) == []


def test_store_refuses_paths_outside_the_quarantine(tmp_path):
    store = QuarantineStore(tmp_path / "q", max_bytes=10)
    with pytest.raises(ValueError):
        store.path_for("../../etc/passwd")


# --- What the uploader claims ------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("photo.jpg", "photo.jpg"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\x\\evil.exe", "evil.exe"),
        ("bad\x00name\n.pdf", "badname.pdf"),
        ("", "unnamed"),
        ("...", "unnamed"),
        (None, "unnamed"),
        ("a" * 300 + ".png", "a" * 255),
    ],
)
def test_clean_filename(raw, expected):
    assert clean_filename(raw) == expected


@pytest.mark.parametrize(
    ("filename", "ext"),
    [("photo.JPG", ".jpg"), ("archive.tar.gz", ".gz"), ("README", None), ("x.p d f", None)],
)
def test_declared_extension(filename, ext):
    assert declared_extension(filename) == ext


def test_declared_mime():
    assert declared_mime("Image/JPEG; charset=binary") == "image/jpeg"
    assert declared_mime("") is None
    assert declared_mime("not a mime") is None


# --- Upload API ----------------------------------------------------------------


def test_upload_requires_login(client):
    assert upload(client).status_code == 401


def test_upload_requires_verified_email(client, make_user, login):
    make_user(is_verified=False)
    login()
    response = upload(client)
    assert response.status_code == 403
    assert "Verify your email" in response.get_json()["error"]


def test_upload_creates_and_runs_analysis(app, client, db, verified_user):
    response = upload(client, filename="../holiday photo.jpg")
    assert response.status_code == 202
    body = response.get_json()
    assert body["id"] == "PS-000001"
    # In tests, jobs run immediately, so the analysis has already been through the pipeline.
    assert body["status"] == "completed"
    assert body["filename"] == "holiday photo.jpg"
    assert body["sha256"] == hashlib.sha256(JPEG_BYTES).hexdigest()
    assert body["quota"]["used"] == 1
    assert response.headers["Location"] == "/api/analyses/PS-000001"

    analysis = db.session.query(Analysis).one()
    assert analysis.declared_ext == ".jpg"
    assert analysis.declared_mime == "image/jpeg"
    assert analysis.engine_version == ENGINE_VERSION
    stored = app.config["QUARANTINE_DIR"] / analysis.sample.stored_path
    assert stored.read_bytes() == JPEG_BYTES
    assert "holiday" not in str(stored)  # the user's filename is never used on disk
    assert db.session.query(AuditEvent).filter_by(event="upload").count() == 1


def test_upload_without_file_or_empty_file(client, verified_user):
    no_file = client.post("/api/analyses", data={}, content_type="multipart/form-data")
    assert no_file.status_code == 400
    assert upload(client, content=b"").status_code == 400


def test_upload_too_large(app, client, verified_user):
    app.config["MAX_CONTENT_LENGTH"] = 1000
    assert upload(client, content=b"x" * 5000).status_code == 413


def test_same_file_from_two_users_is_stored_once(client, db, make_user, login):
    make_user(email="a@example.com", username="alice", is_verified=True)
    make_user(email="b@example.com", username="bob", is_verified=True)
    login(email="a@example.com")
    upload(client)
    client.post("/auth/logout")
    login(email="b@example.com")
    upload(client)
    assert db.session.query(Sample).count() == 1
    assert db.session.query(Analysis).count() == 2


def test_users_cannot_see_each_others_analyses(client, db, make_user, login):
    make_user(email="a@example.com", username="alice", is_verified=True)
    make_user(email="b@example.com", username="bob", is_verified=True)
    login(email="a@example.com")
    upload(client)
    client.post("/auth/logout")

    login(email="b@example.com")
    assert client.get("/api/analyses/PS-000001").status_code == 404  # hidden, not "forbidden"
    assert client.get("/analyses/PS-000001").status_code == 404
    assert client.get("/api/analyses").get_json()["total"] == 0


def test_admin_can_see_all_analyses(client, db, make_user, login):
    make_user(email="a@example.com", username="alice", is_verified=True)
    make_user(email="admin@example.com", username="admin", is_verified=True, role=Role.ADMIN)
    login(email="a@example.com")
    upload(client)
    client.post("/auth/logout")
    login(email="admin@example.com")
    assert client.get("/api/analyses/PS-000001").status_code == 200
    assert client.get("/api/analyses?all=1").get_json()["total"] == 1


@pytest.mark.parametrize("bad_id", ["PS-1", "1", "PS-000999", "../x"])
def test_unknown_or_malformed_ids_give_404(client, verified_user, bad_id):
    assert client.get(f"/api/analyses/{bad_id}").status_code == 404


# --- Quotas --------------------------------------------------------------------


def test_daily_quota_is_enforced(app, client, verified_user):
    app.config["DAILY_STATIC_QUOTA"] = 2
    assert upload(client, content=b"one").status_code == 202
    assert upload(client, content=b"two").status_code == 202
    response = upload(client, content=b"three")
    assert response.status_code == 429
    assert response.get_json()["quota"]["remaining"] == 0


def test_admins_have_no_quota(app, client, make_user, login):
    app.config["DAILY_STATIC_QUOTA"] = 1
    make_user(is_verified=True, role=Role.ADMIN)
    login()
    assert upload(client, content=b"one").status_code == 202
    assert upload(client, content=b"two").status_code == 202


def test_quota_counts_correctly_just_after_midnight_ist(db, verified_user):
    # Regression test: at 00:20 IST (18:50 UTC the previous day), an upload made a
    # minute earlier must count towards today. This once failed on SQLite, which
    # compared the IST midnight with UTC times as plain text.
    moment = datetime(2027, 1, 1, 18, 50, tzinfo=UTC)  # 00:20 IST on 2 January
    db.session.add(
        Analysis(
            user_id=verified_user.id,
            sample=Sample(sha256="b" * 64, size=1, stored_path="x"),
            original_filename="x",
            engine_version=ENGINE_VERSION,
            created_at=moment - timedelta(minutes=1),
        )
    )
    db.session.commit()
    assert static_quota(verified_user, now=moment).used == 1


def test_quota_day_resets_at_midnight_ist(app, db, verified_user):
    # 18:29 UTC = 23:59 IST; 18:31 UTC = 00:01 IST the next day.
    before_midnight = datetime(2026, 12, 31, 18, 29, tzinfo=UTC)
    after_midnight = before_midnight + timedelta(minutes=2)
    db.session.add(
        Analysis(
            user_id=verified_user.id,
            sample=Sample(sha256="a" * 64, size=1, stored_path="x"),
            original_filename="x",
            engine_version=ENGINE_VERSION,
            created_at=before_midnight,
        )
    )
    db.session.commit()
    assert static_quota(verified_user, now=before_midnight).used == 1
    assert static_quota(verified_user, now=after_midnight).used == 0
    assert static_quota(verified_user, now=before_midnight).resets_at.astimezone(UTC) == (
        datetime(2026, 12, 31, 18, 30, tzinfo=UTC)
    )


# --- Reusing earlier results -------------------------------------------------------


def complete(db, analysis, engine_version=ENGINE_VERSION):
    """Pretend the pipeline finished this analysis."""
    analysis.status = AnalysisStatus.COMPLETED
    analysis.verdict = Verdict.BENIGN_CANDIDATE
    analysis.engine_version = engine_version
    analysis.finished_at = datetime.now(UTC)
    db.session.add(
        StageResult(
            analysis=analysis,
            stage="example_stage",  # a made-up stage name, so it never clashes with real ones
            engine_version=engine_version,
            status=StageStatus.COMPLETED,
            result={"formats": ["JPEG"]},
        )
    )
    db.session.commit()


def test_identical_file_reuses_completed_results(client, db, verified_user):
    upload(client)
    complete(db, db.session.get(Analysis, 1))

    body = upload(client).get_json()
    assert body["status"] == "completed"
    assert body["verdict"] == "benign_candidate"
    detail = client.get(body["url"]).get_json()
    assert detail["reused_from"] == "PS-000001"
    stages = {stage["stage"]: stage for stage in detail["stages"]}
    assert stages["example_stage"]["result"] == {"formats": ["JPEG"]}


def test_results_from_an_older_engine_are_not_reused(client, db, verified_user):
    upload(client)
    complete(db, db.session.get(Analysis, 1), engine_version="0.0.1-old")
    body = upload(client).get_json()
    detail = client.get(body["url"]).get_json()
    assert detail["reused_from"] is None  # analysed again instead


# --- Web pages --------------------------------------------------------------------


def test_upload_page_flow(client, db, verified_user):
    page = client.get("/upload")
    assert b"100 of 100 analyses left today" in page.data
    response = client.post(
        "/upload",
        data={"file": (io.BytesIO(JPEG_BYTES), "photo.jpg")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "/analyses/PS-000001"
    detail = client.get("/analyses/PS-000001")
    assert b"photo.jpg" in detail.data
    assert hashlib.sha256(JPEG_BYTES).hexdigest().encode() in detail.data
    assert b"PS-000001" in client.get("/analyses").data


def test_filenames_are_escaped_in_pages(client, verified_user):
    client.post(
        "/upload",
        data={"file": (io.BytesIO(JPEG_BYTES), "<img src=x onerror=alert(1)>.jpg")},
        content_type="multipart/form-data",
    )
    page = client.get("/analyses/PS-000001").get_data(as_text=True)
    assert "<img src=x" not in page
    assert "&lt;img src=x onerror=alert(1)&gt;.jpg" in page


def test_quarantine_folders_are_private(app, client, verified_user):
    upload(client)
    root = app.config["QUARANTINE_DIR"]
    assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
