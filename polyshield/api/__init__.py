"""REST API blueprint, mounted at /api."""

from flask import Blueprint

api_bp = Blueprint("api", __name__)

from polyshield.api import routes  # noqa: E402, F401 - registers routes on api_bp
