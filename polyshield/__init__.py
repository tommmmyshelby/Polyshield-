"""Polyshield application package.

create_app() is the "app factory": it builds a fresh Flask app each time it is
called. Tests call it with the testing config; wsgi.py calls it for real runs.
"""

from flask import Flask

from polyshield.config import get_config
from polyshield.extensions import db, migrate


def create_app(config_name: str | None = None) -> Flask:
    config = get_config(config_name)
    if hasattr(config, "validate"):
        config.validate()

    app = Flask(__name__)
    app.config.from_object(config)

    # Extensions
    db.init_app(app)
    migrate.init_app(app, db, compare_type=True)
    from polyshield import models  # noqa: F401 - registers the tables with SQLAlchemy

    # Blueprints: each area of the app registers its own routes.
    from polyshield.api import api_bp

    app.register_blueprint(api_bp, url_prefix="/api")

    return app
