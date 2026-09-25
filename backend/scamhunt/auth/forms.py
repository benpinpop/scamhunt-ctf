from __future__ import annotations

from flask import current_app
from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Optional, ValidationError

from ..validation.passwords import MAX_LENGTH, password_problems
from ..validation.usernames import normalize_username, username_problems


def _raise_all(field, problems: list[str]) -> None:
    """Show every problem at once rather than only the first."""
    if problems:
        field.errors.extend(problems[:-1])
        raise ValidationError(problems[-1])


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=MAX_LENGTH)])
    remember = BooleanField("Keep me signed in on this device")
    submit = SubmitField("Sign in")


class RegisterForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[DataRequired(), Length(max=64)],
        description="3–32 characters: letters, digits, '.', '_' or '-'.",
    )
    password = PasswordField("Password", validators=[DataRequired()])
    confirm = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="Passwords do not match.")],
    )
    invite_code = StringField("Invite code", validators=[Optional(), Length(max=128)])
    submit = SubmitField("Create account")

    def validate_username(self, field):
        field.data = normalize_username(field.data)
        _raise_all(field, username_problems(field.data))

    def validate_password(self, field):
        _raise_all(
            field,
            password_problems(
                field.data,
                username=normalize_username(self.username.data),
                min_length=current_app.config["PASSWORD_MIN_LENGTH"],
            ),
        )


class AdminPasswordForm(FlaskForm):
    password = PasswordField("New password", validators=[DataRequired()])
    confirm = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="Passwords do not match.")],
    )

    def __init__(self, *args, username: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._username = username

    def validate_password(self, field):
        _raise_all(
            field,
            password_problems(
                field.data, username=self._username, min_length=current_app.config["PASSWORD_MIN_LENGTH"]
            ),
        )


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=MAX_LENGTH)])
    new_password = PasswordField("New password", validators=[DataRequired()])
    confirm = PasswordField(
        "Confirm new password",
        validators=[DataRequired(), EqualTo("new_password", message="Passwords do not match.")],
    )
    submit = SubmitField("Change password")

    def __init__(self, *args, username: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._username = username

    def validate_new_password(self, field):
        if field.data and field.data == self.current_password.data:
            raise ValidationError("The new password must be different from the current one.")
        _raise_all(
            field,
            password_problems(
                field.data, username=self._username, min_length=current_app.config["PASSWORD_MIN_LENGTH"]
            ),
        )
