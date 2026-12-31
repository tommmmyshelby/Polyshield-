import pytest

from polyshield import create_app
from polyshield.auth.emails import outbox
from polyshield.extensions import db as _db
from polyshield.models import User
from polyshield.security import hash_password

STRONG_PASSWORD = "violet-harbour-tractor-58"


@pytest.fixture
def app(tmp_path):
    app = create_app("testing")
    app.config["QUARANTINE_DIR"] = tmp_path / "quarantine"  # a fresh, empty quarantine per test
    with app.app_context():
        _db.create_all()  # fresh database for every test
        yield app
        _db.session.remove()
        _db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def db(app):
    return _db


@pytest.fixture
def emails(app):
    """List of emails 'sent' during the test (the memory mail backend)."""
    box = outbox()
    box.clear()
    return box


@pytest.fixture
def make_user(db):
    def _make(email="tom@example.com", username="tommy", password=STRONG_PASSWORD, **fields):
        user = User(email=email, username=username, password_hash=hash_password(password), **fields)
        db.session.add(user)
        db.session.commit()
        return user

    return _make


@pytest.fixture
def login(client):
    def _login(email="tom@example.com", password=STRONG_PASSWORD, **kwargs):
        return client.post("/auth/login", data={"email": email, "password": password}, **kwargs)

    return _login


@pytest.fixture
def verified_user(make_user, login):
    """A verified analyst who is already logged in."""
    user = make_user(is_verified=True)
    login()
    return user
