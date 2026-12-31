import pytest

from polyshield import create_app
from polyshield.config import ProductionConfig, get_config
from polyshield.version import ENGINE_VERSION


def test_app_uses_testing_config(app):
    assert app.config["TESTING"] is True
    assert app.config["SECRET_KEY"] == "test-secret-key"


def test_health_endpoint(client, monkeypatch):
    from polyshield import health

    monkeypatch.setattr(health, "check_redis", lambda: {"ok": True})  # no Redis needed for tests
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert body["engine_version"] == ENGINE_VERSION


def test_default_upload_limits(app):
    assert app.config["MAX_CONTENT_LENGTH"] == 50 * 1024 * 1024
    assert app.config["DAILY_STATIC_QUOTA"] == 100
    assert app.config["DAILY_SANDBOX_QUOTA"] == 15


def test_session_cookie_is_hardened(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_production_refuses_default_secret_key(monkeypatch):
    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "dev-only-insecure-key")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("production")


def test_unknown_environment_is_rejected():
    with pytest.raises(ValueError, match="Unknown environment"):
        get_config("staging")
