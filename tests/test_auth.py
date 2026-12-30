import re
from datetime import timedelta

import pytest

from polyshield import create_app
from polyshield.extensions import db as _db
from polyshield.models import AuditEvent, Role, User
from polyshield.models.common import as_utc, utcnow
from polyshield.security import RESET_SALT, make_token, password_fingerprint, verify_password
from tests.conftest import STRONG_PASSWORD

NEW_PASSWORD = "copper-lantern-meadow-91"


def link_from(email: dict) -> str:
    """Pull the path of the first link out of an email body."""
    url = re.search(r"https?://\S+", email["body"]).group(0)
    return re.sub(r"^https?://[^/]+", "", url)


def events(db):
    return [e.event for e in db.session.query(AuditEvent).order_by(AuditEvent.id)]


def register(client, email="new@example.com", username="newuser", password=STRONG_PASSWORD):
    return client.post(
        "/auth/register",
        data={"email": email, "username": username, "password": password, "confirm": password},
    )


# --- Registration and verification -------------------------------------------


def test_register_creates_unverified_user_and_sends_link(client, db, emails):
    response = register(client, email="New@Example.com")
    assert response.status_code == 200
    assert b"Check your email" in response.data

    user = db.session.query(User).filter_by(email="new@example.com").one()
    assert user.is_verified is False
    assert user.role == Role.ANALYST
    assert user.password_hash.startswith("$argon2id$")  # never stored in plain text
    assert STRONG_PASSWORD not in user.password_hash
    assert len(emails) == 1 and "/auth/verify/" in emails[0]["body"]
    assert "register" in events(db)


def test_register_rejects_weak_password(client, db, emails):
    response = register(client, password="password123")
    assert b"too easy to guess" in response.data
    assert db.session.query(User).count() == 0
    assert emails == []


def test_register_rejects_password_based_on_username(client, db):
    response = register(client, username="polyshieldfan", password="polyshieldfan2026")
    assert b"too easy to guess" in response.data
    assert db.session.query(User).count() == 0


def test_register_rejects_taken_username_case_insensitively(client, make_user):
    make_user(username="tommy")
    response = register(client, username="TOMMY")
    assert b"That username is taken" in response.data


def test_register_with_existing_email_does_not_reveal_it(client, db, emails, make_user):
    make_user(email="tom@example.com")
    response = register(client, email="tom@example.com", username="someoneelse")
    # Same page as a normal registration...
    assert b"Check your email" in response.data
    # ...no second account, and the real owner is told instead.
    assert db.session.query(User).count() == 1
    assert emails[0]["to"] == "tom@example.com"
    assert "already have one" in emails[0]["body"]


def test_verification_link_verifies_email(client, db, emails):
    register(client)
    response = client.get(link_from(emails[0]))
    assert response.status_code == 302
    assert db.session.query(User).one().is_verified is True
    assert "email_verified" in events(db)


def test_tampered_verification_link_is_rejected(client, db, emails):
    register(client)
    client.get(link_from(emails[0])[:-3] + "abc")
    assert db.session.query(User).one().is_verified is False


# --- Login and logout -----------------------------------------------------------


def test_login_success(client, db, make_user, login):
    make_user()
    response = login()
    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert sess["_user_id"] == "1:1"  # "<id>:<session version>"
    user = db.session.query(User).one()
    assert user.last_login_at is not None
    assert "login_ok" in events(db)


def test_login_email_is_case_insensitive(make_user, login):
    make_user()
    assert login(email="TOM@Example.COM").status_code == 302


@pytest.mark.parametrize(
    ("email", "password"),
    [("tom@example.com", "wrong-password-123"), ("nobody@example.com", STRONG_PASSWORD)],
)
def test_wrong_email_or_password_gives_the_same_message(make_user, login, email, password):
    make_user()
    response = login(email=email, password=password)
    assert response.status_code == 401
    assert b"Invalid email or password." in response.data


def test_account_locks_after_too_many_failures(app, db, make_user, login):
    make_user()
    for _ in range(app.config["LOGIN_MAX_FAILURES"]):
        login(password="wrong-password-123")
    user = db.session.query(User).one()
    assert user.is_locked()
    # Even the right password is refused while locked, with the same message.
    response = login()
    assert response.status_code == 401
    assert b"Invalid email or password." in response.data
    assert "account_locked" in events(db)


def test_lock_expires(db, make_user, login):
    make_user(locked_until=utcnow() - timedelta(minutes=1))
    assert login().status_code == 302


def test_logout(client, make_user, login):
    make_user()
    login()
    client.post("/auth/logout")
    with client.session_transaction() as sess:
        assert "_user_id" not in sess


def test_open_redirect_is_blocked(make_user, login):
    make_user()
    response = login(query_string={"next": "https://evil.example.com/"})
    assert response.headers["Location"] == "/"
    response_ok = login(query_string={"next": "/somewhere"})
    assert response_ok.headers["Location"] in ("/", "/somewhere")


# --- Password reset ------------------------------------------------------------


def test_forgot_password_does_not_reveal_accounts(client, emails, make_user):
    make_user()
    known = client.post("/auth/forgot", data={"email": "tom@example.com"})
    unknown = client.post("/auth/forgot", data={"email": "nobody@example.com"})
    assert b"If an account exists" in known.data
    assert b"If an account exists" in unknown.data
    assert len(emails) == 1  # only the real account gets an email


def test_reset_changes_password_and_ends_old_sessions(client, db, emails, make_user, login):
    make_user()
    login()  # this session should stop working after the reset
    client.post("/auth/forgot", data={"email": "tom@example.com"})
    reset_path = link_from(emails[-1])

    response = client.post(reset_path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert response.status_code == 302

    user = db.session.query(User).one()
    assert verify_password(user.password_hash, NEW_PASSWORD)
    assert user.session_version == 2
    assert "password_reset" in events(db)

    # The link works only once.
    again = client.post(reset_path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert again.headers["Location"].endswith("/auth/forgot")


def test_old_session_cookie_stops_working_after_reset(app, db, make_user):
    user = make_user()
    old_session_id = user.get_id()
    user.session_version += 1
    db.session.commit()
    from polyshield.auth.routes import load_user

    assert load_user(old_session_id) is None
    assert load_user(user.get_id()) is not None


def test_reset_token_for_old_password_is_rejected(client, db, make_user):
    user = make_user()
    token = make_token(RESET_SALT, {"uid": user.id, "pw": password_fingerprint("old-hash")})
    response = client.get(f"/auth/reset/{token}")
    assert response.headers["Location"].endswith("/auth/forgot")


# --- Protections ---------------------------------------------------------------


def test_security_headers(client):
    response = client.get("/auth/login")
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"


def test_csrf_token_is_required_when_enabled(monkeypatch):
    from polyshield.config import TestingConfig

    monkeypatch.setattr(TestingConfig, "WTF_CSRF_ENABLED", True)
    app = create_app("testing")
    with app.app_context():
        _db.create_all()
        response = app.test_client().post(
            "/auth/login", data={"email": "tom@example.com", "password": STRONG_PASSWORD}
        )
        assert response.status_code == 400
        assert b"form expired" in response.data
        _db.drop_all()


def test_login_is_rate_limited(monkeypatch):
    from polyshield.config import TestingConfig

    monkeypatch.setattr(TestingConfig, "RATELIMIT_ENABLED", True)
    app = create_app("testing")
    with app.app_context():
        _db.create_all()
        client = app.test_client()
        codes = [
            client.post("/auth/login", data={"email": "a@b.co", "password": "x"}).status_code
            for _ in range(6)
        ]
        assert codes[:5] == [401] * 5
        assert codes[5] == 429
        _db.drop_all()


def test_create_admin_command(app, db):
    runner = app.test_cli_runner()
    result = runner.invoke(
        args=["create-admin", "--email", "Admin@Example.com", "--username", "admin"],
        input=f"{STRONG_PASSWORD}\n{STRONG_PASSWORD}\n",
    )
    assert result.exit_code == 0, result.output
    admin = db.session.query(User).one()
    assert admin.is_admin and admin.is_verified and admin.email == "admin@example.com"


def test_lock_time_is_stored_with_time_zone(db, make_user):
    user = make_user(locked_until=utcnow() + timedelta(minutes=5))
    db.session.expire_all()
    assert as_utc(db.session.get(User, user.id).locked_until).tzinfo is not None
