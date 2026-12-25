import os
import tempfile
import base64
import secrets

_test_root = tempfile.mkdtemp(prefix="campus-eats-pytest-")
os.environ["SECRET_KEY"] = "pytest-only-secret-key"
os.environ["ADMIN_USERNAME"] = "pytest-admin"
os.environ["ADMIN_PASSWORD"] = "pytest-admin-password"
os.environ["APP_ENV"] = "test"
os.environ["EMAIL_BACKEND"] = "memory"
os.environ["PUBLIC_BASE_URL"] = "https://campus-eats.example.test"
os.environ["TOTP_ENCRYPTION_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
os.environ["RECOVERY_CODE_HMAC_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
os.environ["RATE_LIMIT_HMAC_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
os.environ["DATABASE_PATH"] = os.path.join(_test_root, "import.db")

import pytest

import app as campus


@pytest.fixture
def app(tmp_path):
    campus.app.config.update(
        TESTING=True, DATABASE=str(tmp_path / "test.db"), DATABASE_URL=None,
        WTF_CSRF_ENABLED=False,
    )
    campus.init_db()
    conn = campus.get_db()
    password_hash = campus.generate_password_hash("test-only")
    conn.executemany(
        """INSERT OR REPLACE INTO students
           (student_id,name,phone,password,email,email_verified,email_verified_at)
           VALUES(?,?,?,?,?,1,'2026-01-01T00:00:00Z')""",
        [
            ("S100", "Test Student", "+1-202-555-0100", password_hash, "s100@example.com"),
            ("S200", "Other Test Student", "+1-202-555-0110", password_hash, "s200@example.com"),
            ("S301", "Concurrent Student A", "+1-202-555-0101", password_hash, "s301@example.com"),
            ("S302", "Concurrent Student B", "+1-202-555-0102", password_hash, "s302@example.com"),
        ],
    )
    conn.commit()
    conn.close()
    yield campus.app


@pytest.fixture(autouse=True)
def clear_login_rate_limits():
    campus.login_rate_limiter.reset()
    campus.email_backend.clear()
    yield
    campus.login_rate_limiter.reset()
    campus.email_backend.clear()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def student(client):
    with client.session_transaction() as sess:
        sess.update(role="student", student_id="S100")
    return client


@pytest.fixture
def admin(client):
    with client.session_transaction() as sess:
        sess.update(role="admin", username="pytest-admin", admin_mfa_verified=True)
    return client


@pytest.fixture
def create_order(app, student, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    item_id = conn.execute("SELECT id FROM menu WHERE available=1 LIMIT 1").fetchone()[0]
    conn.close()
    response = student.post("/order", json={
        "student_name": "Forged Name", "student_id": "OTHER", "phone": "111",
        "pickup_time": "5:00 PM", "location": "Block 1, Ground Floor",
        "idempotency_key": "test-create-order-fixture-key",
        "items": [{"id": item_id, "quantity": 2}],
    })
    assert response.status_code == 200
    return response.get_json()["orderId"], item_id
