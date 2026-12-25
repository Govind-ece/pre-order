from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import threading

import pytest
from sqlalchemy.exc import SQLAlchemyError

import app as campus
from database import upgrade_schema
from rate_limiting import DatabaseRateLimiter, RateLimitBackendUnavailable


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


def test_render_config_uses_production_smtp_and_manual_migrations():
    root = Path(__file__).resolve().parents[1]
    render_config = (root / "render.yaml").read_text(encoding="utf-8")
    deployment_guide = (root / "DEPLOYMENT.md").read_text(encoding="utf-8")

    assert "value: production" in render_config
    assert "value: smtp" in render_config
    assert "SMTP_STARTTLS" in render_config
    assert "DATABASE_URL" in render_config
    assert "startCommand: gunicorn" in render_config
    assert "preDeployCommand" not in render_config
    assert "python -m flask --app app db-upgrade" in deployment_guide
