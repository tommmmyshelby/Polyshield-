"""Form definitions. Flask-WTF adds a hidden CSRF token to each form automatically."""

from flask_wtf import FlaskForm
from wtforms import EmailField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError

from polyshield.security import MAX_PASSWORD_LENGTH, password_problems

USERNAME_RULE = Regexp(
    r"^[A-Za-z0-9_.-]+$",
    message="Use only letters, numbers, dots, dashes and underscores.",
)


class RegisterForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Email(), Length(max=254)])
    username = StringField("Username", validators=[DataRequired(), Length(3, 32), USERNAME_RULE])
    password = PasswordField(
        "Password", validators=[DataRequired(), Length(max=MAX_PASSWORD_LENGTH)]
    )
    confirm = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="Passwords do not match.")],
    )
    submit = SubmitField("Create account")

    def validate_password(self, field):
        problems = password_problems(
            field.data, email=self.email.data or "", username=self.username.data or ""
        )
        if problems:
            raise ValidationError(" ".join(problems))


class LoginForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField(
        "Password", validators=[DataRequired(), Length(max=MAX_PASSWORD_LENGTH)]
    )
    submit = SubmitField("Log in")


class ForgotPasswordForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Email(), Length(max=254)])
    submit = SubmitField("Send reset link")


class ResetPasswordForm(FlaskForm):
    password = PasswordField(
        "New password", validators=[DataRequired(), Length(max=MAX_PASSWORD_LENGTH)]
    )
    confirm = PasswordField(
        "Confirm new password",
        validators=[DataRequired(), EqualTo("password", message="Passwords do not match.")],
    )
    submit = SubmitField("Set new password")

    def __init__(self, user=None, **kwargs):
        super().__init__(**kwargs)
        self._user = user

    def validate_password(self, field):
        user = self._user
        problems = password_problems(
            field.data,
            email=user.email if user else "",
            username=user.username if user else "",
        )
        if problems:
            raise ValidationError(" ".join(problems))


class ActionForm(FlaskForm):
    """Validates the CSRF token sent by POST-only buttons (logout, resend email)."""

    submit = SubmitField("Submit")
