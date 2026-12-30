"""Entry point for running the web app: `flask --app wsgi run` or gunicorn wsgi:app."""

from dotenv import load_dotenv

load_dotenv()  # read .env before the config is built

from polyshield import create_app  # noqa: E402

app = create_app()
