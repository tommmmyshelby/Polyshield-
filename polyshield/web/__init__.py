"""HTML pages for signed-in users (dashboard now; upload and results pages later)."""

from flask import Blueprint

web_bp = Blueprint("web", __name__)

from polyshield.web import routes  # noqa: E402, F401 - registers routes on web_bp
