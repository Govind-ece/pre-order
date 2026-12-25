"""Email delivery adapters for student verification messages."""

from dataclasses import dataclass
import os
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


class SesEmailBackend:
    def __init__(self, region, from_address):
        import boto3
        from botocore.config import Config

        self._client = boto3.client(
            "sesv2",
            region_name=region,
            config=Config(
                connect_timeout=2,
                read_timeout=5,
                retries={"mode": "standard", "max_attempts": 3},
            ),
        )
        self._from_address = from_address

    def send(self, message):
        self._client.send_email(
            FromEmailAddress=self._from_address,
            Destination={"ToAddresses": [message.recipient]},
            Content={
                "Simple": {
                    "Subject": {"Data": message.subject, "Charset": "UTF-8"},
                    "Body": {"Text": {"Data": message.text_body, "Charset": "UTF-8"}},
                }
            },
        )


def create_email_backend(name, app_environment, region=None, from_address=None):
    if name == "memory":
        if app_environment not in {"test", "development"}:
            raise RuntimeError("The memory email backend is only available outside production.")
        return MemoryEmailBackend()
    if name == "console":
        if app_environment != "development":
            raise RuntimeError("The console email backend is only available in development.")
        return ConsoleEmailBackend()
    if name == "ses":
        if not region or not from_address:
            raise RuntimeError("SES requires AWS_REGION and EMAIL_FROM_ADDRESS.")
        return SesEmailBackend(region, from_address)
    raise RuntimeError("EMAIL_BACKEND must be console, memory, or ses.")


def email_backend_from_environment():
    app_environment = os.environ.get("APP_ENV", "development").strip().lower()
    if app_environment not in {"development", "test", "production"}:
        raise RuntimeError("APP_ENV must be development, test, or production.")
    default_backend = "memory" if app_environment == "test" else "console"
    backend_name = os.environ.get("EMAIL_BACKEND", default_backend).strip().lower()
    if app_environment == "production" and backend_name != "ses":
        raise RuntimeError("Production requires EMAIL_BACKEND=ses.")
    return (
        app_environment,
        backend_name,
        create_email_backend(
            backend_name,
            app_environment,
            region=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
            from_address=os.environ.get("EMAIL_FROM_ADDRESS"),
        ),
    )
