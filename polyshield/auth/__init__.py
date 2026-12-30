"""Accounts: registration, email verification, login, logout and password reset."""

from flask import Blueprint

auth_bp = Blueprint("auth", __name__)

from polyshield.auth import routes  # noqa: E402, F401 - registers routes on auth_bp
