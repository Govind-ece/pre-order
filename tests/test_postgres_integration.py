from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import runpy
import sys
import threading
from uuid import uuid4

import pyotp
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import NullPool

import app as campus
from database import database_url, dispose_engines, upgrade_schema
from rate_limiting import DatabaseRateLimiter, RateLimitBackendUnavailable


@pytest.fixture
def postgres_app():
    raw_url = os.environ.get("TEST_POSTGRES_DATABASE_URL")
    if not raw_url:
        pytest.skip("Set TEST_POSTGRES_DATABASE_URL for PostgreSQL integration tests.")
    if os.environ.get("BH2_POSTGRES_TEST_DATABASE_DISPOSABLE") != "1":
        pytest.fail("PostgreSQL tests require explicit disposable-database opt-in.")

    base_url = database_url({"DATABASE_URL": raw_url})
    if base_url.get_backend_name() != "postgresql":
        pytest.fail("TEST_POSTGRES_DATABASE_URL must use PostgreSQL.")
    if not base_url.database or "test" not in base_url.database.casefold():
        pytest.fail("PostgreSQL integration database name must contain 'test'.")

    schema = f"p7_integration_{uuid4().hex}"
    admin_engine = create_engine(base_url, poolclass=NullPool)
    with admin_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))

    isolated_url = base_url.update_query_dict(
        {"options": f"-csearch_path={schema}"}
    )
    previous_config = campus.app.config.copy()
    campus.app.config.update(
        DATABASE="unused-postgres-test.db",
        DATABASE_URL=isolated_url.render_as_string(hide_password=False),
        TESTING=True,
        PROPAGATE_EXCEPTIONS=False,
        WTF_CSRF_ENABLED=False,
    )
    try:
        upgrade_schema(campus.app.config)
        yield campus.app
    finally:
        dispose_engines()
        campus.app.config.clear()
        campus.app.config.update(previous_config)
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def _insert_admin_mfa(recovery_codes=(), secret=None):
    username = campus.app.config["ADMIN_USERNAME"]
    secret = secret or pyotp.random_base32()
    hashes = [campus.recovery_code_hash(code) for code in recovery_codes]
    conn = campus.get_db()
    try:
        conn.execute("DELETE FROM admin_audit_log")
        conn.execute("DELETE FROM admin_mfa")
        conn.execute(
            """INSERT INTO admin_mfa
               (username,secret_encrypted,enabled,recovery_hashes,
                recovery_hash_key_id,last_totp_step)
               VALUES(?,?,1,?,?, -1)""",
            (
                username,
                campus.encrypt_totp_secret(secret),
                json.dumps(hashes),
                campus.app.config["RECOVERY_CODE_HMAC_KEY_ID"],
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return username, secret


def _pending_admin_client(username):
    client = campus.app.test_client()
    with client.session_transaction() as session:
        session.update(
            admin_mfa_pending_username=username,
            admin_mfa_pending_at=campus.time.time(),
        )
    return client


def _insert_student(student_id):
    conn = campus.get_db()
    try:
        conn.execute(
            """INSERT INTO students
               (student_id,name,phone,password,email,email_verified,email_verified_at)
               VALUES(?,?,?,?,?,1,'2026-01-01T00:00:00Z')""",
            (
                student_id,
                "Synthetic PostgreSQL Student",
                "+1-202-555-0101",
                campus.generate_password_hash("test-only-password"),
                f"{student_id.lower()}@example.test",
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _submit_concurrently(clients, values):
    barrier = threading.Barrier(len(clients))

    def submit(args):
        client, value = args
        barrier.wait(timeout=10)
        return client.post("/admin/mfa/verify", data=value)

    with ThreadPoolExecutor(max_workers=len(clients)) as executor:
        return list(executor.map(submit, zip(clients, values)))


def test_postgres_mfa_row_is_locked_before_recovery_code_consumption(postgres_app):
    recovery_code = "12ABC-34DEF"
    username, _ = _insert_admin_mfa([recovery_code, "56ABC-78DEF"])
    clients = [_pending_admin_client(username) for _ in range(2)]

    responses = _submit_concurrently(
        clients, [{"recovery_code": recovery_code}] * 2
    )

    assert sorted(response.status_code for response in responses) == [302, 401]
    assert sorted(client.get("/admin").status_code for client in clients) == [200, 302]
    conn = campus.get_db()
    try:
        remaining = json.loads(conn.execute(
            "SELECT recovery_hashes FROM admin_mfa WHERE username=?",
            (username,),
        ).fetchone()[0])
        audit_count = conn.execute(
            """SELECT COUNT(*) FROM admin_audit_log
               WHERE action='mfa.recovery_code_used'"""
        ).fetchone()[0]
    finally:
        conn.close()
    assert remaining == [campus.recovery_code_hash("56ABC-78DEF")]
    assert audit_count == 1


def test_postgres_totp_time_step_is_atomic_under_concurrent_requests(
    postgres_app, monkeypatch
):
    now = int(campus.time.time() // 30) * 30 + 5
    monkeypatch.setattr(campus.time, "time", lambda: now)
    username, secret = _insert_admin_mfa()
    code = pyotp.TOTP(secret).generate_otp(now // 30)
    clients = [_pending_admin_client(username) for _ in range(2)]

    responses = _submit_concurrently(clients, [{"code": code}] * 2)

    assert sorted(response.status_code for response in responses) == [302, 401]
    assert sorted(client.get("/admin").status_code for client in clients) == [200, 302]
    conn = campus.get_db()
    try:
        accepted_step = conn.execute(
            "SELECT last_totp_step FROM admin_mfa WHERE username=?",
            (username,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert accepted_step == now // 30


def test_postgres_recovery_and_audit_rollback_together(postgres_app, monkeypatch):
    recovery_code = "12ABC-34DEF"
    username, _ = _insert_admin_mfa([recovery_code])
    client = _pending_admin_client(username)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("synthetic audit persistence failure")

    monkeypatch.setattr(campus, "write_admin_audit", fail_audit)
    response = client.post(
        "/admin/mfa/verify", data={"recovery_code": recovery_code}
    )
    assert response.status_code == 500
    with client.session_transaction() as session:
        assert session.get("role") != "admin"

    conn = campus.get_db()
    try:
        hashes = json.loads(conn.execute(
            "SELECT recovery_hashes FROM admin_mfa WHERE username=?",
            (username,),
        ).fetchone()[0])
        audit_count = conn.execute(
            """SELECT COUNT(*) FROM admin_audit_log
               WHERE action='mfa.recovery_code_used'"""
        ).fetchone()[0]
    finally:
        conn.close()
    assert hashes == [campus.recovery_code_hash(recovery_code)]
    assert audit_count == 0


def test_postgres_migration_and_schema_constraints(postgres_app):
    _insert_student("PG-CONSTRAINT-TEST")
    conn = campus.get_db()
    try:
        revision = conn.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()[0]
        assert revision == "0002_shared_rate_limits"
        with pytest.raises(IntegrityError):
            conn.execute(
                """INSERT INTO orders
                   (student_name,student_id,phone,order_time,pickup_time,total_amount,status)
                   VALUES('Synthetic','PG-CONSTRAINT-TEST','555-0100',
                          '2026-01-01T00:00:00Z','5:00 PM',1,'picked_up')"""
            )
        conn.rollback()
        assert conn.execute(
            "SELECT COUNT(*) FROM capacity_guard WHERE id=1"
        ).fetchone()[0] == 1
    finally:
        conn.close()


def test_postgres_rate_limiter_is_atomic_across_instances(postgres_app):
    configs = []
    for instance_name in ("a", "b"):
        config = campus.app.config.copy()
        config["DATABASE_URL"] = database_url(config).update_query_dict(
            {"application_name": f"bh2_p8_limiter_{instance_name}"}
        ).render_as_string(hide_password=False)
        configs.append(config)
    limiters = [DatabaseRateLimiter(config, b"p" * 32) for config in configs]
    barrier = threading.Barrier(8)

    def attempt(index):
        barrier.wait(timeout=10)
        return limiters[index % len(limiters)].allow(
            "student-login", "198.51.100.23", 3
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(attempt, range(8)))

    assert sum(results) == 3


def test_postgres_rate_limiter_expiration_and_transaction_rollback(postgres_app):
    limiter = DatabaseRateLimiter(campus.app.config, b"r" * 32)
    scope = "pg-limiter-rollback"
    client = "198.51.100.88"

    assert limiter.allow(scope, client, 2, now=1000)
    conn = campus.get_db()
    try:
        conn.execute(
            """CREATE FUNCTION reject_test_rate_limit_update() RETURNS trigger
               LANGUAGE plpgsql AS $$
               BEGIN RAISE EXCEPTION 'synthetic limiter failure'; END;
               $$"""
        )
        conn.execute(
            """CREATE TRIGGER reject_test_rate_limit_update
               BEFORE UPDATE ON rate_limit_buckets
               FOR EACH ROW EXECUTE FUNCTION reject_test_rate_limit_update()"""
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(RateLimitBackendUnavailable):
        limiter.allow(scope, client, 2, now=1001)

    conn = campus.get_db()
    try:
        conn.execute("DROP TRIGGER reject_test_rate_limit_update ON rate_limit_buckets")
        conn.execute("DROP FUNCTION reject_test_rate_limit_update()")
        conn.commit()
    finally:
        conn.close()

    assert limiter.allow(scope, client, 2, now=1001)
    assert not limiter.allow(scope, client, 2, now=1002)
    assert limiter.allow(scope, client, 2, now=1902)


def test_postgres_rate_limiter_fails_closed_when_backend_is_unavailable(
    postgres_app, monkeypatch
):
    config = campus.app.config.copy()
    config["DATABASE_URL"] = database_url(config).set(
        database="bh2_p8_missing_test_database"
    ).render_as_string(hide_password=False)
    limiter = DatabaseRateLimiter(config, b"f" * 32)

    with pytest.raises(RateLimitBackendUnavailable):
        limiter.allow("student-login", "198.51.100.99", 3)

    monkeypatch.setattr(campus, "login_rate_limiter", limiter)
    response = campus.app.test_client().post(
        "/student/login", data={"email": "synthetic@example.test", "password": "test"}
    )
    assert response.status_code == 503
    assert b"temporarily unavailable" in response.data
    assert b"bh2_p8_missing_test_database" not in response.data


def test_postgres_concurrent_orders_respect_capacity(postgres_app, monkeypatch):
    students = ("PG-CAPACITY-TEST-A", "PG-CAPACITY-TEST-B")
    for student_id in students:
        _insert_student(student_id)
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    try:
        conn.execute(
            """INSERT INTO settings(key,value) VALUES('slot_limit','1')
               ON CONFLICT(key) DO UPDATE SET value=excluded.value"""
        )
        item_id = conn.execute(
            "SELECT id FROM menu WHERE available=1 ORDER BY id LIMIT 1"
        ).fetchone()[0]
        conn.commit()
    finally:
        conn.close()

    payload = {
        "pickup_time": "5:00 PM",
        "location": "Test location",
        "items": [{"id": item_id, "quantity": 1}],
    }

    def submit(student_id):
        client = campus.app.test_client()
        with client.session_transaction() as session:
            session.update(role="student", student_id=student_id)
        return client.post(
            "/order",
            json={
                **payload,
                "idempotency_key": f"capacity-{student_id.lower()}",
            },
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = list(executor.map(submit, students))
    assert sorted(statuses) == [200, 409]
    conn = campus.get_db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 1
    finally:
        conn.close()


def test_postgres_concurrent_idempotent_submissions_return_one_order(
    postgres_app, monkeypatch
):
    student_id = "PG-IDEMPOTENCY-TEST"
    _insert_student(student_id)
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    try:
        item_id = conn.execute(
            "SELECT id FROM menu WHERE available=1 ORDER BY id LIMIT 1"
        ).fetchone()[0]
    finally:
        conn.close()
    payload = {
        "pickup_time": "5:00 PM",
        "location": "Test location",
        "idempotency_key": "postgres-concurrent-idempotency",
        "items": [{"id": item_id, "quantity": 1}],
    }

    def submit(_):
        client = campus.app.test_client()
        with client.session_transaction() as session:
            session.update(role="student", student_id=student_id)
        response = client.post("/order", json=payload)
        return response.status_code, response.get_json()

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(submit, (1, 2)))
    assert [status for status, _ in outcomes] == [200, 200]
    assert outcomes[0][1]["orderId"] == outcomes[1][1]["orderId"]
    conn = campus.get_db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 1
    finally:
        conn.close()


def test_postgres_order_write_rolls_back_all_rows_after_item_failure(
    postgres_app, monkeypatch
):
    student_id = "PG-ROLLBACK-TEST"
    _insert_student(student_id)
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    try:
        item_id = conn.execute(
            "SELECT id FROM menu WHERE available=1 ORDER BY id LIMIT 1"
        ).fetchone()[0]
        conn.execute(
            """CREATE FUNCTION reject_test_order_item() RETURNS trigger
               LANGUAGE plpgsql AS $$
               BEGIN RAISE EXCEPTION 'synthetic item failure'; END;
               $$"""
        )
        conn.execute(
            """CREATE TRIGGER reject_test_order_item
               BEFORE INSERT ON order_items
               FOR EACH ROW EXECUTE FUNCTION reject_test_order_item()"""
        )
        conn.commit()
    finally:
        conn.close()

    client = campus.app.test_client()
    with client.session_transaction() as session:
        session.update(role="student", student_id=student_id)
    response = client.post(
        "/order",
        json={
            "pickup_time": "5:00 PM",
            "location": "Test location",
            "idempotency_key": "postgres-rollback-order-key",
            "items": [{"id": item_id, "quantity": 1}],
        },
    )
    assert response.status_code == 500
    conn = campus.get_db()
    try:
        assert conn.execute(
            "SELECT COUNT(*) FROM orders WHERE student_id=?",
            (student_id,),
        ).fetchone()[0] == 0
        assert conn.execute(
            """SELECT COUNT(*) FROM order_status_history
               WHERE actor_identity=?""",
            (student_id,),
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_postgres_transfer_utility_moves_synthetic_sqlite_data(
    postgres_app, tmp_path, monkeypatch, capsys
):
    source_path = tmp_path / "synthetic-transfer-source.db"
    postgres_config = campus.app.config.copy()
    campus.app.config.update(DATABASE=str(source_path), DATABASE_URL=None)
    try:
        campus.init_db()
        conn = campus.get_db()
        try:
            conn.execute(
                """INSERT INTO students
                   (student_id,name,phone,password,email,email_verified,email_verified_at)
                   VALUES(?,?,?,?,?,1,?)""",
                (
                    "PG-TRANSFER-TEST",
                    "Synthetic Transfer Student",
                    "+1-202-555-0101",
                    campus.generate_password_hash("test-only-password"),
                    "transfer@example.test",
                    "2026-12-25T00:00:00Z",
                ),
            )
            now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            order_id = conn.execute(
                """INSERT INTO orders
                   (student_name,student_id,phone,order_time,pickup_time,total_amount,
                    status,location,pickup_date,idempotency_key,request_hash)
                   VALUES(?,?,?,?,'5:00 PM',80,'pending','Test location',?,
                          'synthetic-transfer-key-01',?) RETURNING id""",
                (
                    "Synthetic Transfer Student",
                    "PG-TRANSFER-TEST",
                    "+1-202-555-0101",
                    now,
                    campus.india_today().isoformat(),
                    "a" * 64,
                ),
            ).fetchone()[0]
            menu_item_id = conn.execute(
                "SELECT id FROM menu ORDER BY id LIMIT 1"
            ).fetchone()[0]
            conn.execute(
                """INSERT INTO order_items
                   (order_id,menu_item_id,quantity,price,item_name)
                   VALUES(?,?,1,80,'Synthetic item')""",
                (order_id, menu_item_id),
            )
            conn.execute(
                """INSERT INTO order_status_history
                   (order_id,from_status,to_status,actor_identity,actor_role,created_at)
                   VALUES(?,NULL,'pending','PG-TRANSFER-TEST','student',?)""",
                (order_id, now),
            )
            conn.execute(
                """INSERT INTO ratings
                   (order_id,menu_item_id,student_id,rating,comment,created_at)
                   VALUES(?,?,'PG-TRANSFER-TEST',5,'Synthetic test rating',?)""",
                (order_id, menu_item_id, now),
            )
            conn.commit()
        finally:
            conn.close()


    finally:
        dispose_engines()
        campus.app.config.clear()
        campus.app.config.update(postgres_config)

    script_path = (
        Path(__file__).resolve().parents[1]
        / "scripts"
        / "transfer_sqlite_to_postgres.py"
    )
    monkeypatch.setenv("DATABASE_URL", postgres_config["DATABASE_URL"])
    monkeypatch.setattr(
        sys, "argv", [str(script_path), "--source", str(source_path)]
    )
    transfer_module = runpy.run_path(str(script_path), run_name="transfer_test")
    transfer_module["main"]()
    assert "row counts and checksums matched" in capsys.readouterr().out

    conn = campus.get_db()
    try:
        assert conn.execute(
            "SELECT COUNT(*) FROM students WHERE student_id='PG-TRANSFER-TEST'"
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM order_status_history h JOIN orders o ON o.id=h.order_id "
            "WHERE o.student_id='PG-TRANSFER-TEST'"
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM ratings WHERE student_id='PG-TRANSFER-TEST'"
        ).fetchone()[0] == 1
    finally:
        conn.close()


def test_postgres_student_and_admin_workflow(postgres_app, monkeypatch):
    campus.email_backend.clear()
    student = campus.app.test_client()
    registration = student.post(
        "/student/register",
        data={
            "name": "Synthetic Workflow Student",
            "student_id": "PG-WORKFLOW-01",
            "phone": "555-0101",
            "email": "pg.workflow@example.com",
            "password": "synthetic-workflow-password",
            "confirm_password": "synthetic-workflow-password",
        },
    )
    assert registration.status_code == 202
    match = re.search(
        r"#([A-Za-z0-9_-]{40,60})",
        campus.email_backend.messages[-1].text_body,
    )
    assert match
    assert student.post(
        "/student/verify-email", data={"token": match.group(1)}
    ).status_code == 200
    assert student.post(
        "/student/login",
        data={
            "email": "pg.workflow@example.com",
            "password": "synthetic-workflow-password",
        },
    ).status_code == 302
    assert student.get("/menu").status_code == 200

    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    try:
        item_id = conn.execute(
            "SELECT id FROM menu WHERE available=1 ORDER BY id LIMIT 1"
        ).fetchone()[0]
    finally:
        conn.close()
    order_payload = {
        "pickup_time": "5:00 PM",
        "location": "Synthetic test pickup point",
        "items": [{"id": item_id, "quantity": 1}],
    }
    first_order = student.post(
        "/order",
        json={**order_payload, "idempotency_key": "pg-workflow-order-0001"},
    )
    cancelled_order = student.post(
        "/order",
        json={**order_payload, "idempotency_key": "pg-workflow-order-0002"},
    )
    assert first_order.status_code == cancelled_order.status_code == 200
    first_order_id = first_order.json["orderId"]
    cancelled_order_id = cancelled_order.json["orderId"]
    assert student.post(
        f"/my-orders/{cancelled_order_id}/cancel"
    ).json["success"]
    assert student.get("/my-orders").status_code == 200
    assert student.get("/admin/orders").status_code == 302
    assert student.get("/admin/audit").status_code == 302
    history = student.get("/my-orders/data").json
    assert {order["id"] for order in history} == {
        first_order_id,
        cancelled_order_id,
    }

    admin = campus.app.test_client()
    enrollment_secret = campus.issue_mfa_enrollment_secret()
    login = admin.post(
        "/admin/login",
        data={
            "username": campus.app.config["ADMIN_USERNAME"],
            "password": campus.app.config["ADMIN_PASSWORD"],
            "enrollment_secret": enrollment_secret,
        },
    )
    assert login.status_code == 302
    conn = campus.get_db()
    try:
        encrypted_secret = conn.execute(
            "SELECT secret_encrypted FROM admin_mfa WHERE username=?",
            (campus.app.config["ADMIN_USERNAME"],),
        ).fetchone()[0]
    finally:
        conn.close()
    totp_secret = campus.decrypt_totp_secret(encrypted_secret)
    enrollment = admin.post(
        "/admin/mfa/verify", data={"code": pyotp.TOTP(totp_secret).now()}
    )
    assert enrollment.status_code == 200
    dashboard = admin.get("/admin")
    assert dashboard.status_code == 200
    assert b"Recent Admin Audit History" in dashboard.data
    assert admin.get("/admin/orders").status_code == 200
    for status in ("approved", "preparing", "ready", "collected"):
        response = admin.put(
            f"/admin/orders/{first_order_id}/status", json={"status": status}
        )
        assert response.status_code == 200

    category = sorted(campus.CATEGORIES)[0]
    created_menu_item = admin.post(
        "/admin/menu",
        json={
            "name": "Synthetic PostgreSQL Menu Item",
            "description": "Disposable integration test item",
            "price": 7.5,
            "category": category,
        },
    )
    assert created_menu_item.status_code == 201
    menu_item_id = created_menu_item.json["id"]
    assert admin.put(
        f"/admin/menu/{menu_item_id}",
        json={
            "name": "Updated Synthetic Menu Item",
            "description": "Updated disposable test item",
            "price": 8.5,
            "category": category,
        },
    ).status_code == 200
    assert admin.delete(f"/admin/menu/{menu_item_id}").status_code == 200
    assert admin.post(f"/admin/menu/{menu_item_id}/restore").status_code == 200
    analytics = admin.get("/admin/analytics")
    assert analytics.status_code == 200
    assert any(
        row["day"] == campus.india_today().isoformat()
        and row["revenue"] > 0
        for row in analytics.json["daily"]
    )
    audit_response = admin.get("/admin/audit")
    assert audit_response.status_code == 200
    audit_actions = {entry["action"] for entry in audit_response.json}
    assert all("ip_address" not in entry for entry in audit_response.json)
    assert student.get("/my-orders/data").json[0]["status"] == "collected"

    conn = campus.get_db()
    try:
        statuses = dict(
            conn.execute(
                "SELECT id,status FROM orders WHERE id IN (?,?)",
                (first_order_id, cancelled_order_id),
            ).fetchall()
        )
    finally:
        conn.close()
    assert statuses == {
        first_order_id: "collected",
        cancelled_order_id: "cancelled",
    }
    assert {
        "order.status_changed",
        "menu.created",
        "menu.updated",
        "menu.retired",
        "menu.restored",
    }.issubset(audit_actions)
