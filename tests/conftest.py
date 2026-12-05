import os
import tempfile
import uuid

_test_root = tempfile.mkdtemp(prefix="campus-eats-pytest-")
os.environ["SECRET_KEY"] = "pytest-only-secret-key"
os.environ["ADMIN_USERNAME"] = "pytest-admin"
os.environ["ADMIN_PASSWORD"] = "pytest-admin-password"
os.environ["DATABASE_PATH"] = os.path.join(_test_root, "import.db")

import pytest

import app as campus


@pytest.fixture
def app(tmp_path):
    campus.app.config.update(TESTING=True, DATABASE=str(tmp_path / "test.db"), WTF_CSRF_ENABLED=False)
    campus.init_db()
    yield campus.app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def student(client):
    with client.session_transaction() as sess:
        sess.update(role="student", student_id="S100", student_name="Test Student", phone="9000000000")
    return client


@pytest.fixture
def admin(client):
    with client.session_transaction() as sess:
        sess.update(role="admin", username="pytest-admin")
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
        "items": [{"id": item_id, "quantity": 2}],
    })
    assert response.status_code == 200
    return response.get_json()["orderId"], item_id
