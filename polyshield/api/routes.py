"""API routes.

Commit 1 has only a basic health check. Commit 5 extends it to report the
database, Redis and Celery worker status.
"""

from flask import jsonify

from polyshield.api import api_bp
from polyshield.version import APP_VERSION, ENGINE_VERSION


@api_bp.get("/health")
def health():
    return jsonify(status="ok", app_version=APP_VERSION, engine_version=ENGINE_VERSION)
