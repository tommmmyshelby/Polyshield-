"""Command-line tools: `flask --app wsgi create-admin`."""

import click
from flask import Blueprint

from polyshield.extensions import db
from polyshield.models import Role, User
from polyshield.security import hash_password, password_problems

cli_bp = Blueprint("cli", __name__, cli_group=None)


@cli_bp.cli.command("create-admin")
@click.option("--email", prompt=True, help="Admin email address")
@click.option("--username", prompt=True, help="Admin username")
@click.password_option(help="Admin password (asked for twice, hidden)")
def create_admin(email: str, username: str, password: str) -> None:
    """Create an admin account, or promote an existing account to admin."""
    email = email.strip().lower()
    user = User.query.filter_by(email=email).one_or_none()

    if user is not None:
        user.role = Role.ADMIN
        user.is_verified = True
        db.session.commit()
        click.echo(f"Existing account {user.username} is now an admin. Password unchanged.")
        return

    problems = password_problems(password, email=email, username=username)
    if problems:
        raise click.ClickException(" ".join(problems))
    if User.query.filter(db.func.lower(User.username) == username.strip().lower()).first():
        raise click.ClickException("That username is taken.")

    db.session.add(
        User(
            email=email,
            username=username,
            password_hash=hash_password(password),
            role=Role.ADMIN,
            is_verified=True,
        )
    )
    db.session.commit()
    click.echo(f"Admin account {username} created.")
