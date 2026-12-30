"""Flask extensions, created once here and connected to the app in create_app().

Keeping them in their own module lets models and other code import them
without importing the whole app (which would cause circular imports).
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_mail import Mail
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

# A naming convention gives every index and constraint a predictable name, so
# migrations can find and change them later (otherwise PostgreSQL invents names).
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


db = SQLAlchemy(model_class=Base)
migrate = Migrate()

# Login sessions
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to continue."
login_manager.session_protection = "strong"

# CSRF protection for every form and state-changing request
csrf = CSRFProtect()

# Rate limits are counted per client IP address and stored in Redis
limiter = Limiter(key_func=get_remote_address)

# Outgoing email (used only when MAIL_BACKEND = "smtp")
mail = Mail()
