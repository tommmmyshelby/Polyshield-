"""Entry point for the background workers.

Development (one terminal, worker plus the 5-minute stuck-job checker):
    uv run celery -A celery_worker worker -B -Q static --loglevel=info
"""

from dotenv import load_dotenv

load_dotenv()

from polyshield import create_app  # noqa: E402

flask_app = create_app()
celery = flask_app.extensions["celery"]
