"""Email delivery adapters for student verification messages."""

from dataclasses import dataclass
from email.message import EmailMessage as MimeEmailMessage
import os
import smtplib
import ssl
import threading


@dataclass(frozen=True)
class EmailMessage:
    recipient: str
    subject: str
    text_body: str


class MemoryEmailBackend:
    def __init__(self):
        self.messages = []
        self._lock = threading.Lock()

    def send(self, message):
        with self._lock:
            self.messages.append(message)

    def clear(self):
        with self._lock:
            self.messages.clear()


class ConsoleEmailBackend:
    def send(self, message):
        print(
            f"\n--- Campus Eats development email ---\n"
            f"To: {message.recipient}\n"
            f"Subject: {message.subject}\n\n"
            f"{message.text_body}\n",
            flush=True,
        )


class SmtpEmailBackend:
    def __init__(self, host, port, from_address, starttls, username=None, password=None):
        if not host or not from_address:
            raise RuntimeError(
                "SMTP requires SMTP_HOST and EMAIL_FROM_ADDRESS."
            )
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise RuntimeError(
                "SMTP_PORT must be an integer between 1 and 65535."
            )
        if not starttls:
            raise RuntimeError("SMTP_STARTTLS must be true.")
        if bool(username) != bool(password):
            raise RuntimeError(
                "SMTP_USERNAME and SMTP_PASSWORD must be configured together."
            )
        self._host = host
        self._port = port
        self._from_address = from_address
        self._username = username
        self._password = password

    def send(self, message):
        outgoing = MimeEmailMessage()
        outgoing["From"] = self._from_address
        outgoing["To"] = message.recipient
        outgoing["Subject"] = message.subject
        outgoing.set_content(message.text_body)

        with smtplib.SMTP(self._host, self._port, timeout=10) as client:
            client.ehlo()
            client.starttls(context=ssl.create_default_context())
            client.ehlo()
            if self._username is not None:
                client.login(self._username, self._password)
            client.send_message(outgoing)


def create_email_backend(
    name,
    app_environment,
    host=None,
    port=None,
    from_address=None,
    starttls=False,
    username=None,
    password=None,
):
    if name == "memory":
        if app_environment not in {"test", "development"}:
            raise RuntimeError("The memory email backend is only available outside production.")
        return MemoryEmailBackend()
    if name == "console":
        if app_environment != "development":
            raise RuntimeError("The console email backend is only available in development.")
        return ConsoleEmailBackend()
    if name == "smtp":
        return SmtpEmailBackend(
            host,
            port,
            from_address,
            starttls,
            username=username,
            password=password,
        )
    raise RuntimeError("EMAIL_BACKEND must be console, memory, or smtp.")


def email_backend_from_environment():
    app_environment = os.environ.get("APP_ENV", "development").strip().lower()
    if app_environment not in {"development", "test", "production"}:
        raise RuntimeError("APP_ENV must be development, test, or production.")
    default_backend = "memory" if app_environment == "test" else "console"
    backend_name = os.environ.get("EMAIL_BACKEND", default_backend).strip().lower()
    if app_environment == "production" and backend_name != "smtp":
        raise RuntimeError("Production requires EMAIL_BACKEND=smtp.")
    smtp_options = {}
    if backend_name == "smtp":
        smtp_port_value = os.environ.get("SMTP_PORT", "").strip()
        try:
            smtp_port = int(smtp_port_value) if smtp_port_value else None
        except ValueError:
            raise RuntimeError(
                "SMTP_PORT must be an integer between 1 and 65535."
            ) from None
        smtp_options = {
            "host": os.environ.get("SMTP_HOST", "").strip(),
            "port": smtp_port,
            "from_address": os.environ.get("EMAIL_FROM_ADDRESS", "").strip(),
            "starttls": os.environ.get("SMTP_STARTTLS", "").strip().lower()
            in {"1", "true", "yes", "on"},
            "username": os.environ.get("SMTP_USERNAME") or None,
            "password": os.environ.get("SMTP_PASSWORD") or None,
        }
    return (
        app_environment,
        backend_name,
        create_email_backend(
            backend_name,
            app_environment,
            **smtp_options,
        ),
    )
