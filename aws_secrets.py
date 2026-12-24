import re

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError


REQUIRED_PARAMETERS = (
    "SECRET_KEY",
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD",
    "TOTP_ENCRYPTION_KEY",
    "RECOVERY_CODE_HMAC_KEY",
    "RATE_LIMIT_HMAC_KEY",
    "DATABASE_URL",
    "EMAIL_FROM_ADDRESS",
)
OPTIONAL_PARAMETERS = (
    "RECOVERY_CODE_HMAC_KEY_ID",
    "LEGACY_RECOVERY_CODE_HMAC_KEY",
    "LEGACY_RECOVERY_CODE_HMAC_KEY_ID",
)
_PREFIX_PATTERN = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z")


def load_parameter_store_values(prefix, region=None, client=None):
    normalized_prefix = prefix.strip("/")
    if not _PREFIX_PATTERN.fullmatch(normalized_prefix):
        raise RuntimeError("SSM_PARAMETER_PREFIX must be a valid parameter path.")
    names = [
        f"/{normalized_prefix}/{name}"
        for name in REQUIRED_PARAMETERS + OPTIONAL_PARAMETERS
    ]
    if client is None:
        client = boto3.client(
            "ssm",
            region_name=region,
            config=Config(
                connect_timeout=2,
                read_timeout=3,
                retries={"mode": "standard", "max_attempts": 2},
            ),
        )
    parameters = []
    try:
        for offset in range(0, len(names), 10):
            response = client.get_parameters(
                Names=names[offset:offset + 10],
                WithDecryption=True,
            )
            parameters.extend(response.get("Parameters", []))
    except (BotoCoreError, ClientError):
        raise RuntimeError(
            "Production configuration is temporarily unavailable."
        ) from None

    expected = {
        f"/{normalized_prefix}/{name}": name
        for name in REQUIRED_PARAMETERS + OPTIONAL_PARAMETERS
    }
    values = {
        expected[param["Name"]]: param["Value"]
        for param in parameters
        if param.get("Name") in expected
        and isinstance(param.get("Value"), str)
        and param["Value"]
    }
    if not set(REQUIRED_PARAMETERS).issubset(values):
        raise RuntimeError("Required production configuration is missing from SSM.")
    return values


def load_runtime_secrets(environ=None, client=None):
    import os

    environ = os.environ if environ is None else environ
    app_environment = environ.get("APP_ENV", "development").strip().lower()
    provider = environ.get("SECRETS_PROVIDER", "environment").strip().lower()
    if provider not in {"environment", "ssm"}:
        raise RuntimeError("SECRETS_PROVIDER must be environment or ssm.")
    if app_environment == "production" and provider != "ssm":
        raise RuntimeError("Production requires SECRETS_PROVIDER=ssm.")
    if provider != "ssm":
        return
    prefix = environ.get("SSM_PARAMETER_PREFIX", "")
    if not prefix:
        raise RuntimeError("SSM_PARAMETER_PREFIX is required for SSM secrets.")
    values = load_parameter_store_values(
        prefix,
        environ.get("AWS_REGION") or environ.get("AWS_DEFAULT_REGION"),
        client,
    )
    environ.update(values)
