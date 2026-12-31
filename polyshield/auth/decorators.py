"""Route guards used by other parts of the app."""

from functools import wraps

from flask import abort, flash, redirect, request, url_for
from flask_login import current_user


def verified_required(view):
    """Allow only logged-in users whose email is verified (e.g. for uploads)."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            if request.path.startswith("/api/"):
                abort(401)
            return redirect(url_for("auth.login", next=request.path))
        if not current_user.is_verified:
            if request.path.startswith("/api/"):
                abort(403, description="Verify your email address first.")
            flash("Please verify your email address first.", "warning")
            return redirect(url_for("web.index"))
        return view(*args, **kwargs)

    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapper
