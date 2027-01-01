"""Polyshield application package.

create_app() is the "app factory": it builds a fresh Flask app each time it is
called. Tests call it with the testing config; wsgi.py calls it for real runs.

Imports are kept inside the functions on purpose: the isolated analysis child
process imports modules from this package, and it should not load Flask, the
database layer or any other web machinery it does not need.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flask import Flask


def create_app(config_name: str | None = None) -> Flask:
    from flask import Flask

    from polyshield.config import get_config
    from polyshield.extensions import csrf, db, limiter, login_manager, mail, migrate
    from polyshield.pipeline.celery_app import celery_init_app

    config = get_config(config_name)
    if hasattr(config, "validate"):
        config.validate()

    # Load formats.yaml now, so a mistake in it stops the app from starting
    # instead of producing wrong analysis results later.
    from polyshield.registry import load_registry

    load_registry()

    app = Flask(__name__)
    app.config.from_object(config)

    # Extensions
    db.init_app(app)
    migrate.init_app(app, db, compare_type=True)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    mail.init_app(app)
    from polyshield import models  # noqa: F401 - registers the tables with SQLAlchemy

    celery_init_app(app)

    # Blueprints: each area of the app registers its own routes.
    from polyshield.api import api_bp
    from polyshield.auth import auth_bp
    from polyshield.auth.cli import cli_bp
    from polyshield.web import web_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(cli_bp)

    from polyshield.security import apply_security_headers

    app.after_request(apply_security_headers)
    _register_error_handlers(app)

    return app


def _register_error_handlers(app: Flask) -> None:
    """Friendly pages for common errors; JSON for API requests."""
    from flask import jsonify, render_template, request
    from flask_wtf.csrf import CSRFError

    messages = {
        400: "The request could not be understood.",
        401: "Please log in first.",
        403: "You do not have permission to do that.",
        404: "That page does not exist.",
        413: "That file is too large.",
        429: "Too many attempts. Please wait a little and try again.",
    }

    def render_error(status: int, message: str):
        if request.path.startswith("/api/"):
            return jsonify(error=message), status
        return render_template("error.html", status=status, message=message), status

    for status, default_message in messages.items():

        def handler(error, status=status, default_message=default_message):
            # Show a description only if our code set one (never framework defaults).
            description = getattr(error, "description", None)
            if description == getattr(type(error), "description", None):
                description = None
            return render_error(status, description or default_message)

        app.register_error_handler(status, handler)

    @app.errorhandler(CSRFError)
    def csrf_error(_error):
        return render_error(400, "Your form expired. Please go back, reload the page and retry.")
