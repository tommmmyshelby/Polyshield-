"""Security helpers: password hashing and strength checks, signed tokens,
safe redirects, the audit log, and HTTP security headers.
"""

import hashlib
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import current_app, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from zxcvbn import zxcvbn

from polyshield.extensions import db
from polyshield.models import AuditEvent

# --------------------------------------------------------------------------
# Passwords
# --------------------------------------------------------------------------

# Argon2id with the library's defaults (OWASP-recommended memory-hard hashing).
_hasher = PasswordHasher()

# Checked when the email is unknown, so a login attempt takes the same time
# whether or not the account exists (prevents finding accounts by timing).
_DUMMY_HASH = _hasher.hash("polyshield-dummy-password")

MAX_PASSWORD_LENGTH = 128


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """True when the hash was made with older settings and should be upgraded."""
    return _hasher.check_needs_rehash(password_hash)


def password_problems(password: str, *, email: str = "", username: str = "") -> list[str]:
    """Return reasons the password is unacceptable (an empty list means it is fine)."""
    min_length = current_app.config["MIN_PASSWORD_LENGTH"]
    if len(password) < min_length:
        return [f"Use at least {min_length} characters."]
    if len(password) > MAX_PASSWORD_LENGTH:
        return [f"Use at most {MAX_PASSWORD_LENGTH} characters."]

    # zxcvbn estimates how guessable a password is, using lists of common
    # passwords, names, keyboard patterns and the user's own details.
    user_inputs = [value for value in (email, email.split("@")[0], username) if value]
    result = zxcvbn(password, user_inputs=user_inputs)
    if result["score"] < current_app.config["MIN_PASSWORD_SCORE"]:
        feedback = result["feedback"]
        problems = ["This password is too easy to guess."]
        if feedback.get("warning"):
            problems.append(feedback["warning"])
        problems.extend(feedback.get("suggestions", []))
        return problems
    return []


# --------------------------------------------------------------------------
# Signed, time-limited tokens (email verification and password reset links)
# --------------------------------------------------------------------------

VERIFY_SALT = "email-verify"
RESET_SALT = "password-reset"


def _serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=salt)


def make_token(salt: str, payload: dict) -> str:
    return _serializer(salt).dumps(payload)


def read_token(salt: str, token: str, max_age: int) -> dict | None:
    """Return the payload, or None if the token is forged, altered or expired."""
    try:
        return _serializer(salt).loads(token, max_age=max_age)
    except (SignatureExpired, BadSignature):
        return None


def password_fingerprint(password_hash: str) -> str:
    """Short digest of the current password hash, placed inside reset tokens.

    After the password changes the fingerprint no longer matches, so a reset
    link works only once and old links stop working.
    """
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------
# Redirects
# --------------------------------------------------------------------------


def is_safe_redirect(target: str | None) -> bool:
    """Allow only same-site paths like "/dashboard" (blocks open redirects)."""
    if not target:
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc and target.startswith("/") and "\\" not in target


# --------------------------------------------------------------------------
# Audit log
# --------------------------------------------------------------------------


def audit(event: str, user=None, **details) -> None:
    """Record a security event. Committed with the caller's transaction."""
    db.session.add(
        AuditEvent(
            user_id=getattr(user, "id", None),
            event=event,
            ip=request.remote_addr if request else None,
            details=details or None,
        )
    )


# --------------------------------------------------------------------------
# HTTP security headers
# --------------------------------------------------------------------------

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)


def apply_security_headers(response):
    headers = response.headers
    headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.is_secure:
        headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith("/auth/"):
        # Pages with forms and tokens should never be cached.
        headers["Cache-Control"] = "no-store"
    return response
