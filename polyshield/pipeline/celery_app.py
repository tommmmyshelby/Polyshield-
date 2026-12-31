"""Connecting Celery (background jobs) to the Flask app.

Every task runs inside a Flask app context, so tasks can use the database and
config exactly like web requests do. This follows the pattern in Flask's own
documentation ("Background Tasks with Celery").
"""

from celery import Celery, Task
from flask import Flask


def celery_init_app(app: Flask) -> Celery:
    class FlaskTask(Task):
        def __call__(self, *args, **kwargs):
            with app.app_context():
                return self.run(*args, **kwargs)

    celery_app = Celery(app.name, task_cls=FlaskTask)
    celery_app.config_from_object(app.config["CELERY"])
    celery_app.set_default()
    app.extensions["celery"] = celery_app

    from polyshield.pipeline import tasks  # noqa: F401 - registers the tasks

    return celery_app
