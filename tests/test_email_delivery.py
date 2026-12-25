import ssl

import pytest

import email_delivery
from email_delivery import (
    EmailMessage,
    SmtpEmailBackend,
    create_email_backend,
    email_backend_from_environment,
)


class FakeSMTP:
    def __init__(self, events, fail_delivery=False):
        self.events = events
        self.fail_delivery = fail_delivery

    def __enter__(self):
        self.events.append("connect")
        return self

    def __exit__(self, *_args):
        self.events.append("close")

    def ehlo(self):
        self.events.append("ehlo")

    def starttls(self, context):
        assert isinstance(context, ssl.SSLContext)
        self.events.append("starttls")

    def login(self, username, password):
        self.events.append(("login", username, password))

    def send_message(self, message):
        self.events.append(("send", message))
        if self.fail_delivery:
            raise RuntimeError("synthetic SMTP failure")


def test_smtp_uses_starttls_before_authentication_and_sends_message(monkeypatch):
    events = []
    monkeypatch.setattr(
        email_delivery.smtplib,
        "SMTP",
        lambda host, port, timeout: FakeSMTP(events),
    )
    backend = SmtpEmailBackend(
        "smtp.example.test",
        587,
        "no-reply@example.test",
        True,
        username="smtp-user",
        password="smtp-password",
    )

    backend.send(EmailMessage("student@example.test", "Verify", "Synthetic body"))

    assert events[:5] == ["connect", "ehlo", "starttls", "ehlo",
                          ("login", "smtp-user", "smtp-password")]
    sent_message = next(event[1] for event in events if isinstance(event, tuple)
                        and event[0] == "send")
    assert sent_message["From"] == "no-reply@example.test"
    assert sent_message["To"] == "student@example.test"
    assert sent_message["Subject"] == "Verify"
    assert sent_message.get_content().strip() == "Synthetic body"


def test_smtp_authentication_is_optional(monkeypatch):
    events = []
    monkeypatch.setattr(
        email_delivery.smtplib,
        "SMTP",
        lambda host, port, timeout: FakeSMTP(events),
    )
    backend = SmtpEmailBackend(
        "smtp.example.test", 587, "no-reply@example.test", True
    )

    backend.send(EmailMessage("student@example.test", "Verify", "Synthetic body"))

    assert "starttls" in events
    assert not any(isinstance(event, tuple) and event[0] == "login"
                   for event in events)


def test_smtp_delivery_failure_is_propagated_without_logging(monkeypatch):
    events = []
    monkeypatch.setattr(
        email_delivery.smtplib,
        "SMTP",
        lambda host, port, timeout: FakeSMTP(events, fail_delivery=True),
    )
    backend = SmtpEmailBackend(
        "smtp.example.test", 587, "no-reply@example.test", True
    )

    with pytest.raises(RuntimeError, match="synthetic SMTP failure"):
        backend.send(
            EmailMessage("student@example.test", "Verify", "Synthetic body")
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"host": None},
        {"port": None},
        {"from_address": None},
        {"starttls": False},
    ],
)
def test_smtp_requires_host_port_sender_and_starttls(overrides):
    options = {
        "host": "smtp.example.test",
        "port": 587,
        "from_address": "no-reply@example.test",
        "starttls": True,
    }
    options.update(overrides)

    with pytest.raises(RuntimeError):
        create_email_backend("smtp", "production", **options)


@pytest.mark.parametrize(
    "username,password",
    [("smtp-user", None), (None, "smtp-password")],
)
def test_smtp_authentication_requires_both_credentials(username, password):
    with pytest.raises(RuntimeError, match="configured together"):
        create_email_backend(
            "smtp",
            "production",
            host="smtp.example.test",
            port=587,
            from_address="no-reply@example.test",
            starttls=True,
            username=username,
            password=password,
        )


def test_production_email_backend_uses_smtp_environment(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("EMAIL_BACKEND", "smtp")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_STARTTLS", "true")
    monkeypatch.setenv("EMAIL_FROM_ADDRESS", "no-reply@example.test")
    monkeypatch.delenv("SMTP_USERNAME", raising=False)
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)

    environment, backend_name, backend = email_backend_from_environment()

    assert environment == "production"
    assert backend_name == "smtp"
    assert isinstance(backend, SmtpEmailBackend)


def test_empty_smtp_authentication_environment_is_treated_as_unset(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("EMAIL_BACKEND", "smtp")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_STARTTLS", "true")
    monkeypatch.setenv("EMAIL_FROM_ADDRESS", "no-reply@example.test")
    monkeypatch.setenv("SMTP_USERNAME", "")
    monkeypatch.setenv("SMTP_PASSWORD", "")

    _environment, _backend_name, backend = email_backend_from_environment()

    assert backend._username is None
    assert backend._password is None
