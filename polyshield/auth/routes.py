"""Account routes.

Security rules applied throughout:
- Messages never reveal whether an email is registered (no account enumeration).
- Passwords are hashed with Argon2id; nothing stores or logs them in plain text.
- Every state-changing request is a POST carrying a CSRF token.
- Sensitive endpoints are rate-limited per IP address.
- Every security event is written to the audit log.
"""

from datetime import timedelta

from flask import (
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user

from polyshield.auth import auth_bp
from polyshield.auth.emails import send_email
from polyshield.auth.forms import (
    ActionForm,
    ForgotPasswordForm,
    LoginForm,
    RegisterForm,
    ResetPasswordForm,
)
from polyshield.extensions import db, limiter, login_manager
from polyshield.models import User
from polyshield.models.common import utcnow
from polyshield.security import (
    RESET_SALT,
    VERIFY_SALT,
    audit,
    hash_password,
    is_safe_redirect,
    make_token,
    password_fingerprint,
    password_needs_rehash,
    read_token,
    verify_password,
)

GENERIC_LOGIN_ERROR = "Invalid email or password."


@login_manager.user_loader
def load_user(session_id: str):
    """Turn the "<id>:<session version>" value in the cookie back into a user."""
    user_id, _, version = session_id.partition(":")
    if not user_id.isdigit() or not version.isdigit():
        return None
    user = db.session.get(User, int(user_id))
    if user is None or user.session_version != int(version):
        return None  # password was reset since this session started
    return user


@login_manager.unauthorized_handler
def unauthorized():
    """Not logged in: API callers get 401, browsers go to the login page."""
    if request.path.startswith("/api/"):
        abort(401)
    flash(login_manager.login_message, "warning")
    return redirect(url_for("auth.login", next=request.path))


# --------------------------------------------------------------------------
# Helpers that build and send the emails
# --------------------------------------------------------------------------


def send_verification_email(user: User) -> None:
    token = make_token(VERIFY_SALT, {"uid": user.id, "email": user.email})
    link = url_for("auth.verify_email", token=token, _external=True)
    hours = current_app.config["VERIFY_TOKEN_MAX_AGE"] // 3600
    send_email(
        user.email, "Verify your Polyshield account", "verify", user=user, link=link, hours=hours
    )


def send_reset_email(user: User) -> None:
    token = make_token(RESET_SALT, {"uid": user.id, "pw": password_fingerprint(user.password_hash)})
    link = url_for("auth.reset_password", token=token, _external=True)
    minutes = current_app.config["RESET_TOKEN_MAX_AGE"] // 60
    send_email(
        user.email, "Reset your Polyshield password", "reset", user=user, link=link, minutes=minutes
    )


# --------------------------------------------------------------------------
# Registration and email verification
# --------------------------------------------------------------------------


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("web.index"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        username = form.username.data.strip()

        if User.query.filter(db.func.lower(User.username) == username.lower()).first():
            form.username.errors.append("That username is taken.")
            return render_template("auth/register.html", form=form)

        existing = User.query.filter_by(email=email).one_or_none()
        if existing:
            # Do not reveal that the email is registered. Tell its real owner instead.
            send_email(
                email,
                "Someone tried to register with your email",
                "already_registered",
                user=existing,
                login_link=url_for("auth.login", _external=True),
                forgot_link=url_for("auth.forgot_password", _external=True),
            )
            audit("register_existing_email", existing)
        else:
            user = User(
                email=email, username=username, password_hash=hash_password(form.password.data)
            )
            db.session.add(user)
            db.session.flush()  # assigns user.id, needed inside the verification token
            send_verification_email(user)
            audit("register", user)
        db.session.commit()
        return render_template("auth/check_email.html", email=email, reason="register")

    return render_template("auth/register.html", form=form)


@auth_bp.get("/verify/<token>")
def verify_email(token: str):
    payload = read_token(VERIFY_SALT, token, current_app.config["VERIFY_TOKEN_MAX_AGE"])
    user = db.session.get(User, payload["uid"]) if payload else None

    if user is None or user.email != payload.get("email"):
        flash("That verification link is invalid or has expired.", "error")
        return redirect(url_for("auth.login"))

    if not user.is_verified:
        user.is_verified = True
        audit("email_verified", user)
        db.session.commit()
    flash("Your email is verified.", "success")
    return redirect(
        url_for("web.index") if current_user.is_authenticated else url_for("auth.login")
    )


@auth_bp.post("/resend-verification")
@login_required
@limiter.limit("3 per hour")
def resend_verification():
    if ActionForm().validate_on_submit() and not current_user.is_verified:
        send_verification_email(current_user)
        audit("verification_resent", current_user)
        db.session.commit()
        flash("We have sent a new verification link to your email.", "success")
    return redirect(url_for("web.index"))


# --------------------------------------------------------------------------
# Login and logout
# --------------------------------------------------------------------------


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("web.index"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).one_or_none()
        now = utcnow()

        if user is not None and user.is_locked(now):
            # Same message as a wrong password, so locking does not reveal the account.
            verify_password(None, form.password.data)  # keep the timing identical
            audit("login_blocked_locked", user)
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("auth/login.html", form=form), 401

        if user is None or not verify_password(user.password_hash, form.password.data):
            if user is not None:
                user.failed_logins += 1
                if user.failed_logins >= current_app.config["LOGIN_MAX_FAILURES"]:
                    lock_minutes = current_app.config["LOGIN_LOCK_MINUTES"]
                    user.locked_until = now + timedelta(minutes=lock_minutes)
                    user.failed_logins = 0
                    audit("account_locked", user, minutes=lock_minutes)
            audit("login_failed", user, email=email if user is None else None)
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("auth/login.html", form=form), 401

        # Success
        user.failed_logins = 0
        user.locked_until = None
        user.last_login_at = now
        if password_needs_rehash(user.password_hash):
            user.password_hash = hash_password(form.password.data)
        audit("login_ok", user)
        db.session.commit()

        session.clear()  # start a fresh session (prevents session fixation)
        login_user(user)
        session.permanent = True  # expires after PERMANENT_SESSION_LIFETIME

        next_page = request.args.get("next")
        return redirect(next_page if is_safe_redirect(next_page) else url_for("web.index"))

    return render_template("auth/login.html", form=form)


@auth_bp.post("/logout")
@login_required
def logout():
    if ActionForm().validate_on_submit():
        audit("logout", current_user)
        db.session.commit()
        logout_user()
        session.clear()
        flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))


# --------------------------------------------------------------------------
# Password reset
# --------------------------------------------------------------------------


@auth_bp.route("/forgot", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def forgot_password():
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).one_or_none()
        if user is not None:
            send_reset_email(user)
            audit("password_reset_requested", user)
            db.session.commit()
        # Same page whether or not the account exists.
        return render_template("auth/check_email.html", email=email, reason="reset")
    return render_template("auth/forgot.html", form=form)


@auth_bp.route("/reset/<token>", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def reset_password(token: str):
    payload = read_token(RESET_SALT, token, current_app.config["RESET_TOKEN_MAX_AGE"])
    user = db.session.get(User, payload["uid"]) if payload else None
    if user is None or payload.get("pw") != password_fingerprint(user.password_hash):
        flash("That reset link is invalid, expired or already used.", "error")
        return redirect(url_for("auth.forgot_password"))

    form = ResetPasswordForm(user=user)
    if form.validate_on_submit():
        user.password_hash = hash_password(form.password.data)
        user.session_version += 1  # logs out every existing session
        user.failed_logins = 0
        user.locked_until = None
        user.is_verified = True  # the reset link proved they own the email
        audit("password_reset", user)
        db.session.commit()
        logout_user()
        session.clear()
        flash("Your password has been changed. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/reset.html", form=form)
