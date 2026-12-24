from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import threading
import base64

import boto3
import pytest
from sqlalchemy.exc import SQLAlchemyError

import app as campus
from aws_secrets import (
    REQUIRED_PARAMETERS,
    load_parameter_store_values,
    load_runtime_secrets,
)
from database import upgrade_schema
from email_delivery import EmailMessage, SesEmailBackend
from lambda_edge_body_hash import handler as edge_body_hash
from rate_limiting import DatabaseRateLimiter, RateLimitBackendUnavailable


class FakeSSMClient:
    def __init__(self, omit=()):
        self.omit = set(omit)
        self.calls = []

    def get_parameters(self, **kwargs):
        self.calls.append(kwargs)
        parameters = []
        for name in kwargs["Names"]:
            key = name.rsplit("/", 1)[-1]
            if key not in self.omit:
                parameters.append({"Name": name, "Value": f"synthetic-{key}"})
        return {"Parameters": parameters, "InvalidParameters": []}


def test_parameter_store_loads_required_values_with_decryption():
    client = FakeSSMClient()
    values = load_parameter_store_values("campus-eats/prod", "us-east-1", client)

    assert set(REQUIRED_PARAMETERS).issubset(values)
    assert all(call["WithDecryption"] is True for call in client.calls)
    assert all(len(call["Names"]) <= 10 for call in client.calls)
    assert sum(len(call["Names"]) for call in client.calls) == 11


def test_parameter_store_missing_secret_fails_without_echoing_parameter_name():
    client = FakeSSMClient(omit={"DATABASE_URL"})

    with pytest.raises(RuntimeError, match="Required production configuration"):
        load_parameter_store_values("campus-eats/prod", "us-east-1", client)


def test_parameter_store_requires_ses_sender_address():
    client = FakeSSMClient(omit={"EMAIL_FROM_ADDRESS"})

    with pytest.raises(RuntimeError, match="Required production configuration"):
        load_parameter_store_values("campus-eats/prod", "us-east-1", client)


def test_production_secrets_require_ssm_provider():
    environ = {"APP_ENV": "production", "SECRETS_PROVIDER": "environment"}

    with pytest.raises(RuntimeError, match="Production requires SECRETS_PROVIDER"):
        load_runtime_secrets(environ)


def test_database_rate_limiter_shares_sliding_window_between_instances(tmp_path):
    config = {
        "DATABASE": str(tmp_path / "shared-rate-limits.db"),
        "DATABASE_URL": None,
    }
    upgrade_schema(config)
    first = DatabaseRateLimiter(config, b"k" * 32)
    second = DatabaseRateLimiter(config, b"k" * 32)

    assert first.allow("student", "198.51.100.7", 2, now=1000)
    assert second.allow("student", "198.51.100.7", 2, now=1100)
    assert not first.allow("student", "198.51.100.7", 2, now=1200)
    assert second.allow("student", "198.51.100.7", 2, now=1900)


def test_sqlite_rate_limiter_allows_only_limit_under_concurrent_requests(tmp_path):
    config = {
        "DATABASE": str(tmp_path / "concurrent-rate-limits.db"),
        "DATABASE_URL": None,
    }
    upgrade_schema(config)
    limiters = [
        DatabaseRateLimiter(config, b"c" * 32),
        DatabaseRateLimiter(config, b"c" * 32),
    ]
    barrier = threading.Barrier(8)

    def attempt(index):
        barrier.wait(timeout=10)
        return limiters[index % len(limiters)].allow(
            "student-login", "198.51.100.8", 3
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(attempt, range(8)))

    assert sum(results) == 3


def test_database_rate_limiter_fails_closed_when_schema_is_unavailable(tmp_path):
    limiter = DatabaseRateLimiter(
        {
            "DATABASE": str(tmp_path / "unmigrated.db"),
            "DATABASE_URL": None,
        },
        b"k" * 32,
    )

    with pytest.raises(RateLimitBackendUnavailable):
        limiter.allow("student", "synthetic-client", 5)


def test_application_returns_generic_unavailable_when_shared_limiter_fails(
    client, monkeypatch
):
    class UnavailableLimiter:
        def allow(self, *_args, **_kwargs):
            raise RateLimitBackendUnavailable("synthetic backend error")

    monkeypatch.setattr(campus, "login_rate_limiter", UnavailableLimiter())
    response = client.post(
        "/student/login",
        data={"student_id": "S100", "password": "test-only"},
    )

    assert response.status_code == 503
    assert b"temporarily unavailable" in response.data
    assert b"synthetic backend error" not in response.data


def test_health_endpoints_report_status_and_safe_request_ids(client):
    for path, expected_status in (("/healthz", "ok"), ("/readyz", "ready")):
        response = client.get(path)
        assert response.status_code == 200
        assert response.json["status"] == expected_status
        assert re.fullmatch(r"[0-9a-f]{32}", response.headers["X-Request-ID"])


def test_database_readiness_failure_is_logged_as_a_sanitized_event(
    client, app, monkeypatch
):
    events = []

    def fail_database_connection():
        raise SQLAlchemyError("synthetic database connection detail")

    monkeypatch.setattr(campus, "get_db", fail_database_connection)
    monkeypatch.setattr(
        campus,
        "log_application_event",
        lambda level, event, **fields: events.append((level, event, fields)),
    )
    monkeypatch.setitem(app.config, "LOG_FORMAT", "json")

    response = client.get("/readyz")

    assert response.status_code == 503
    assert response.json == {"status": "unavailable"}
    assert events[0] == ("error", "database_readiness_failed", {})
    assert all(
        "synthetic database connection detail" not in str(event)
        for event in events
    )
    assert b"synthetic database connection detail" not in response.data


def test_ses_backend_uses_bounded_standard_retries_without_sending_email(monkeypatch):
    calls = {}

    class FakeSESClient:
        def send_email(self, **kwargs):
            calls["email"] = kwargs

    def fake_boto3_client(service, **kwargs):
        calls["service"] = service
        calls["config"] = kwargs["config"]
        return FakeSESClient()

    monkeypatch.setattr(boto3, "client", fake_boto3_client)
    backend = SesEmailBackend("us-east-1", "no-reply@example.test")
    backend.send(EmailMessage("student@example.test", "Test", "Synthetic test"))

    assert calls["service"] == "sesv2"
    assert calls["config"].retries == {"mode": "standard", "max_attempts": 3}
    assert calls["email"]["Destination"]["ToAddresses"] == [
        "student@example.test"
    ]


def test_cloudfront_origin_handler_hashes_post_body_and_sets_https():
    body = b"csrf_token=synthetic&quantity=2"
    request = {
        "method": "POST",
        "uri": "/orders",
        "headers": {
            "x-amz-content-sha256": [
                {"key": "X-Amz-Content-Sha256", "value": "untrusted"}
            ]
        },
        "body": {
            "encoding": "base64",
            "data": base64.b64encode(body).decode("ascii"),
            "inputTruncated": False,
        },
    }

    result = edge_body_hash(
        {"Records": [{"cf": {"request": request}}]}, None
    )

    assert result["headers"]["x-amz-content-sha256"][0]["value"] == hashlib.sha256(
        body
    ).hexdigest()
    assert result["headers"]["x-forwarded-proto"][0]["value"] == "https"


def test_cloudfront_origin_handler_supports_get_without_a_body():
    request = {"method": "GET", "uri": "/", "headers": {}}

    result = edge_body_hash(
        {"Records": [{"cf": {"request": request}}]}, None
    )

    assert result["headers"]["x-amz-content-sha256"][0]["value"] == hashlib.sha256(
        b""
    ).hexdigest()


def test_cloudfront_origin_handler_rejects_truncated_body():
    result = edge_body_hash(
        {
            "Records": [
                {
                    "cf": {
                        "request": {
                            "body": {"inputTruncated": True},
                            "headers": {},
                        }
                    }
                }
            ]
        },
        None,
    )

    assert result["status"] == "413"
    assert "body" not in result.get("headers", {})


def test_cloudfront_template_protects_origins_and_preserves_flask_requests():
    template_path = (
        Path(__file__).resolve().parents[1]
        / "deploy"
        / "aws"
        / "application.json"
    )
    resources = json.loads(template_path.read_text(encoding="utf-8"))["Resources"]
    url = resources["ApplicationFunctionUrl"]["Properties"]
    distribution = resources["ApplicationDistribution"]["Properties"][
        "DistributionConfig"
    ]
    default_behavior = distribution["DefaultCacheBehavior"]
    request_policy = resources["ApplicationOriginRequestPolicy"]["Properties"][
        "OriginRequestPolicyConfig"
    ]
    static_bucket = resources["StaticBucket"]["Properties"][
        "PublicAccessBlockConfiguration"
    ]

    assert url["AuthType"] == "AWS_IAM"
    assert resources["ApplicationFunction"]["Properties"]["Environment"][
        "Variables"
    ]["SESSION_COOKIE_SECURE"] == "1"
    assert "DATABASE_PATH" not in resources["ApplicationFunction"]["Properties"][
        "Environment"
    ]["Variables"]
    assert default_behavior["CachePolicyId"] == (
        "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
    )
    assert default_behavior["LambdaFunctionAssociations"][0]["IncludeBody"]
    assert all(static_bucket.values())
    assert request_policy["CookiesConfig"]["CookieBehavior"] == "all"
    assert request_policy["QueryStringsConfig"]["QueryStringBehavior"] == "all"
    assert "Authorization" not in request_policy["HeadersConfig"]["Headers"]
    assert default_behavior["ViewerProtocolPolicy"] == "redirect-to-https"
    assert set(default_behavior["AllowedMethods"]) == {
        "GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"
    }
    lambda_oac = resources["LambdaOriginAccessControl"]["Properties"][
        "OriginAccessControlConfig"
    ]
    assert lambda_oac["OriginAccessControlOriginType"] == "lambda"
    assert lambda_oac["SigningBehavior"] == "always"
    assert lambda_oac["SigningProtocol"] == "sigv4"
    metric_filter = resources["DatabaseUnavailableMetricFilter"]["Properties"]
    assert "database_readiness_failed" in metric_filter["FilterPattern"]
    assert "rate_limit_backend_unavailable" in metric_filter["FilterPattern"]
    assert "OperationalError" in metric_filter["FilterPattern"]
    assert "DatabaseUnavailableAlarm" in resources

    runtime_statements = resources["ApplicationRole"]["Properties"]["Policies"][
        0
    ]["PolicyDocument"]["Statement"]
    ssm_statement = next(
        statement for statement in runtime_statements
        if "ssm:GetParameters" in statement["Action"]
    )
    assert "${SSMParameterPrefix}/*" in ssm_statement["Resource"]["Fn::Sub"]
    ses_statement = next(
        statement for statement in runtime_statements
        if "ses:SendEmail" in statement["Action"]
    )
    assert ses_statement["Resource"] == {"Ref": "SESIdentityArn"}

    for permission_name in (
        "AllowCloudFrontFunctionUrlInvoke",
        "AllowCloudFrontFunctionInvoke",
    ):
        permission = resources[permission_name]["Properties"]
        assert permission["Principal"] == "cloudfront.amazonaws.com"
        assert "ApplicationDistribution" in permission["SourceArn"]["Fn::Sub"]
    assert {"LambdaErrorsAlarm", "LambdaThrottlesAlarm",
            "LambdaDurationAlarm", "LambdaConcurrencyAlarm"}.issubset(resources)


def test_ecr_template_scans_and_uses_immutable_image_tags():
    template_path = (
        Path(__file__).resolve().parents[1]
        / "deploy"
        / "aws"
        / "ecr-repository.json"
    )
    repository = json.loads(template_path.read_text(encoding="utf-8"))[
        "Resources"
    ]["ApplicationImageRepository"]["Properties"]

    assert repository["ImageScanningConfiguration"]["ScanOnPush"] is True
    assert repository["ImageTagMutability"] == "IMMUTABLE"


def test_edge_template_publishes_environment_free_version():
    template_path = (
        Path(__file__).resolve().parents[1]
        / "deploy"
        / "aws"
        / "edge-function.json"
    )
    resources = json.loads(template_path.read_text(encoding="utf-8"))[
        "Resources"
    ]
    function = resources["EdgeBodyHashFunction"]["Properties"]
    statements = resources["EdgeExecutionRole"]["Properties"]["Policies"][
        0
    ]["PolicyDocument"]["Statement"]
    create_log_group = next(
        statement for statement in statements
        if "logs:CreateLogGroup" in statement["Action"]
    )
    assert function["Runtime"] == "python3.12"
    assert function["Handler"] == "lambda_edge_body_hash.handler"
    assert "Environment" not in function
    assert "/aws/lambda/${EdgeFunctionName}" in create_log_group["Resource"]["Fn::Sub"]
    assert "EdgeBodyHashVersion" in resources


def test_edge_artifact_bucket_blocks_public_access_and_keeps_versions():
    template_path = (
        Path(__file__).resolve().parents[1]
        / "deploy"
        / "aws"
        / "edge-artifact-bucket.json"
    )
    bucket = json.loads(template_path.read_text(encoding="utf-8"))[
        "Resources"
    ]["EdgeArtifactBucket"]["Properties"]

    assert all(bucket["PublicAccessBlockConfiguration"].values())
    assert bucket["VersioningConfiguration"]["Status"] == "Enabled"


def test_container_uses_non_root_user_and_lambda_web_adapter_readiness():
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    gunicorn = (root / "gunicorn.conf.py").read_text(encoding="utf-8")
    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")

    assert "/opt/extensions/lambda-adapter" in dockerfile
    assert "AWS_LWA_READINESS_CHECK_PATH=/readyz" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "accesslog = None" in gunicorn
    assert "*.db" in dockerignore
    assert "*.db.*" in dockerignore
