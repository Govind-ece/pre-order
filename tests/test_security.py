import os
import re
import hashlib
import hmac
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import pyotp
import pytest
from cryptography.fernet import Fernet

import app as campus


def _add_student():
    conn = campus.get_db()
    conn.execute(
        "INSERT OR REPLACE INTO students(student_id,name,phone,password) VALUES(?,?,?,?)",
        ("LOGIN1", "Login Test", "555-0100", campus.generate_password_hash("student-password")),
    )
    conn.commit()
    conn.close()


def _admin_credentials():
    return {
        "username": os.environ["ADMIN_USERNAME"],
        "password": os.environ["ADMIN_PASSWORD"],
    }


def _fetchone(query, params=()):
    conn = campus.get_db()
    try:
        return conn.execute(query, params).fetchone()
    finally:
        conn.close()


def _enroll_admin(client, now=None):
    enrollment_secret = campus.issue_mfa_enrollment_secret()
    credentials = {**_admin_credentials(), "enrollment_secret": enrollment_secret}
    response = client.post("/admin/login", data=credentials)
    assert response.status_code == 302
    assert response.location.endswith("/admin/mfa/verify")
    assert enrollment_secret not in response.get_data(as_text=True)
    stored_token = _fetchone(
        "SELECT secret_hash,consumed_at FROM admin_mfa_enrollment WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    )
    assert stored_token["secret_hash"] != enrollment_secret
    assert stored_token["consumed_at"] is not None
    record = _fetchone(
        "SELECT secret_encrypted FROM admin_mfa WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    )
    secret = campus.decrypt_totp_secret(record["secret_encrypted"])
    totp = pyotp.TOTP(secret)
    code = totp.now() if now is None else totp.generate_otp(int(now // totp.interval))
    response = client.post("/admin/mfa/verify", data={"code": code})
    assert response.status_code == 200
    codes = re.findall(r"<code>([A-F0-9]{5}-[A-F0-9]{5})</code>", response.get_data(as_text=True))
    assert len(codes) == campus.RECOVERY_CODE_COUNT
    return secret, codes


def test_student_login_is_rate_limited_and_uses_generic_errors(client):
    responses = [
        client.post("/student/login", data={"student_id": "missing", "password": "wrong"})
        for _ in range(5)
    ]
    assert all(response.status_code == 200 for response in responses)
    assert len({response.get_data(as_text=True) for response in responses}) == 1
    assert client.post("/student/login", data={"student_id": "LOGIN1", "password": "wrong"}).status_code == 429


def test_admin_login_is_rate_limited(client):
    for _ in range(3):
        response = client.post("/admin/login", data={"username": "wrong", "password": "wrong"})
        assert response.status_code == 200
        assert "Invalid username or password." in response.get_data(as_text=True)
    assert client.post("/admin/login", data=_admin_credentials()).status_code == 429


def test_login_rate_limit_expires_after_fifteen_minutes():
    limiter = campus.InMemoryRateLimiter()
    assert all(limiter.allow("student", "test-ip", 5, now=0) for _ in range(5))
    assert not limiter.allow("student", "test-ip", 5, now=899)
    assert limiter.allow("student", "test-ip", 5, now=900)


def test_student_login_refreshes_session_and_sets_eight_hour_cookie(client, app):
    _add_student()
    with client.session_transaction() as sess:
        sess["pre_auth_state"] = "discard"
    response = client.post("/student/login", data={"student_id": "LOGIN1", "password": "student-password"})
    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert sess["role"] == "student"
        assert sess["student_id"] == "LOGIN1"
        assert "pre_auth_state" not in sess
        assert sess.permanent
        assert sess["session_nonce"]
        assert "student_name" not in sess
        assert "phone" not in sess
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    expires = parsedate_to_datetime(re.search(r"Expires=([^;]+)", cookie).group(1))
    remaining = (expires - datetime.now(timezone.utc)).total_seconds()
    assert 28790 <= remaining <= 28800
    assert app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(hours=8)


def test_session_cookie_secure_flag_follows_https_setting(client, app):
    old_setting = app.config["SESSION_COOKIE_SECURE"]
    app.config["SESSION_COOKIE_SECURE"] = True
    try:
        with client.session_transaction() as sess:
            sess.permanent = True
        response = client.get("/student/login")
        assert "Secure" in response.headers.get("Set-Cookie", "")
    finally:
        app.config["SESSION_COOKIE_SECURE"] = old_setting


def test_admin_mfa_enrollment_and_totp_login(client, app):
    secret, codes = _enroll_admin(client)
    record = _fetchone(
        "SELECT enabled,secret_encrypted,recovery_hashes FROM admin_mfa WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    )
    assert record["enabled"] == 1
    assert record["secret_encrypted"] != secret
    assert campus.decrypt_totp_secret(record["secret_encrypted"]) == secret
    assert all(code.replace("-", "") not in record["recovery_hashes"] for code in codes)
    assert client.get("/admin").status_code == 200

    client.post("/admin/logout")
    response = client.post("/admin/login", data=_admin_credentials())
    assert response.status_code == 302
    totp = pyotp.TOTP(secret)
    next_step = int(campus.time.time() // totp.interval) + 1
    response = client.post(
        "/admin/mfa/verify",
        data={"code": totp.generate_otp(next_step)},
    )
    assert response.status_code == 302
    assert response.location.endswith("/admin")
    assert client.get("/admin").status_code == 200


def test_recovery_code_is_hashed_and_single_use(client):
    _, codes = _enroll_admin(client)
    recovery_code = codes[0]
    stored = _fetchone(
        "SELECT recovery_hashes FROM admin_mfa WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    )["recovery_hashes"]
    assert recovery_code.replace("-", "") not in stored
    assert recovery_code not in stored

    client.post("/admin/logout")
    client.post("/admin/login", data=_admin_credentials())
    response = client.post("/admin/mfa/verify", data={"recovery_code": recovery_code})
    assert response.status_code == 302
    assert client.get("/admin").status_code == 200

    client.post("/admin/logout")
    client.post("/admin/login", data=_admin_credentials())
    response = client.post("/admin/mfa/verify", data={"recovery_code": recovery_code})
    assert response.status_code == 401
    with client.session_transaction() as sess:
        assert sess.get("role") != "admin"


def test_first_enrollment_requires_unexpired_one_time_secret(client, app):
    credentials = _admin_credentials()
    response = client.post("/admin/login", data=credentials)
    assert response.status_code == 200
    assert "Invalid username or password." in response.get_data(as_text=True)
    assert _fetchone("SELECT COUNT(*) FROM admin_mfa")[0] == 0
    with client.session_transaction() as sess:
        assert "admin_mfa_pending_username" not in sess

    expired_secret = campus.issue_mfa_enrollment_secret(expires_minutes=1)
    conn = campus.get_db()
    conn.execute(
        "UPDATE admin_mfa_enrollment SET expires_at='2000-01-01T00:00:00Z' WHERE username=?",
        (credentials["username"],),
    )
    conn.commit()
    conn.close()
    response = client.post(
        "/admin/login",
        data={**credentials, "enrollment_secret": expired_secret},
    )
    assert response.status_code == 200
    assert "Invalid username or password." in response.get_data(as_text=True)
    assert _fetchone("SELECT COUNT(*) FROM admin_mfa")[0] == 0

    enrollment_secret = campus.issue_mfa_enrollment_secret()
    response = client.post(
        "/admin/login",
        data={**credentials, "enrollment_secret": enrollment_secret},
    )
    assert response.status_code == 302
    assert enrollment_secret not in response.get_data(as_text=True)
    assert _fetchone("SELECT enabled FROM admin_mfa WHERE username=?", (credentials["username"],))[0] == 0

    replay_client = campus.app.test_client()
    response = replay_client.post(
        "/admin/login",
        data={**credentials, "enrollment_secret": enrollment_secret},
        environ_overrides={"REMOTE_ADDR": "198.51.100.20"},
    )
    assert response.status_code == 200
    with replay_client.session_transaction() as sess:
        assert "admin_mfa_pending_username" not in sess


def test_recovery_code_cannot_authenticate_twice_concurrently(client, app):
    _, codes = _enroll_admin(client)
    recovery_code = codes[0]
    clients = [campus.app.test_client(), campus.app.test_client()]
    ips = ["198.51.100.30", "198.51.100.31"]
    for mfa_client, ip in zip(clients, ips):
        response = mfa_client.post(
            "/admin/login", data=_admin_credentials(),
            environ_overrides={"REMOTE_ADDR": ip},
        )
        assert response.status_code == 302

    barrier = threading.Barrier(2)

    def submit(args):
        mfa_client, ip = args
        barrier.wait(timeout=10)
        return mfa_client.post(
            "/admin/mfa/verify", data={"recovery_code": recovery_code},
            environ_overrides={"REMOTE_ADDR": ip},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(submit, zip(clients, ips)))
    assert sorted(response.status_code for response in responses) == [302, 401]
    dashboard_statuses = [mfa_client.get("/admin").status_code for mfa_client in clients]
    assert sorted(dashboard_statuses) == [200, 302]
    stored = json.loads(_fetchone(
        "SELECT recovery_hashes FROM admin_mfa WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    )[0])
    assert campus.recovery_code_hash(recovery_code) not in stored


def test_totp_time_step_cannot_be_replayed(client, app, monkeypatch):
    now = [int(campus.time.time() // 30) * 30 + 5]
    monkeypatch.setattr(campus.time, "time", lambda: now[0])
    secret, _ = _enroll_admin(client, now[0])
    current_step_code = pyotp.TOTP(secret).generate_otp(now[0] // 30)
    client.post("/admin/logout")
    assert client.post("/admin/login", data=_admin_credentials()).status_code == 302
    response = client.post("/admin/mfa/verify", data={"code": current_step_code})
    assert response.status_code == 401
    assert client.get("/admin").status_code == 302


def test_same_totp_time_step_authenticates_only_one_concurrent_request(client, app, monkeypatch):
    now = [int(campus.time.time() // 30) * 30 + 5]
    monkeypatch.setattr(campus.time, "time", lambda: now[0])
    secret, _ = _enroll_admin(client, now[0])
    now[0] = (int(now[0] // 30) + 1) * 30 + 5
    code = pyotp.TOTP(secret).generate_otp(now[0] // 30)

    clients = [campus.app.test_client(), campus.app.test_client()]
    ips = ["198.51.100.40", "198.51.100.41"]
    for mfa_client, ip in zip(clients, ips):
        assert mfa_client.post(
            "/admin/login", data=_admin_credentials(),
            environ_overrides={"REMOTE_ADDR": ip},
        ).status_code == 302

    barrier = threading.Barrier(2)

    def submit(args):
        mfa_client, ip = args
        barrier.wait(timeout=10)
        return mfa_client.post(
            "/admin/mfa/verify", data={"code": code},
            environ_overrides={"REMOTE_ADDR": ip},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(submit, zip(clients, ips)))
    assert sorted(response.status_code for response in responses) == [302, 401]
    assert sorted(mfa_client.get("/admin").status_code for mfa_client in clients) == [200, 302]


@pytest.mark.parametrize(
    ("path", "role"),
    [("/student/logout", "student"), ("/admin/logout", "admin")],
)
def test_logout_requires_post_and_csrf(client, app, path, role):
    app.config["WTF_CSRF_ENABLED"] = True
    with client.session_transaction() as sess:
        if role == "student":
            sess.update(role="student", student_id="S100")
        else:
            sess.update(role="admin", username=os.environ["ADMIN_USERNAME"], admin_mfa_verified=True)

    assert client.get(path).status_code == 405
    with client.session_transaction() as sess:
        assert sess["role"] == role

    response = client.post(path)
    assert response.status_code == 400
    with client.session_transaction() as sess:
        assert sess["role"] == role
    app.config["WTF_CSRF_ENABLED"] = False


def test_recovery_consumption_rolls_back_when_audit_write_fails(client, app):
    _, codes = _enroll_admin(client)
    recovery_code = codes[0]
    client.post("/admin/logout")
    assert client.post("/admin/login", data=_admin_credentials()).status_code == 302
    conn = campus.get_db()
    conn.execute(
        """CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON admin_audit_log
           WHEN NEW.action='mfa.recovery_code_used'
           BEGIN SELECT RAISE(ABORT,'review audit failure'); END"""
    )
    conn.commit()
    conn.close()

    app.logger.disabled = True
    try:
        response = client.post("/admin/mfa/verify", data={"recovery_code": recovery_code})
    finally:
        app.logger.disabled = False
    assert response.status_code == 500
    with client.session_transaction() as sess:
        assert sess.get("role") != "admin"

    conn = campus.get_db()
    stored = json.loads(conn.execute(
        "SELECT recovery_hashes FROM admin_mfa WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    ).fetchone()[0])
    audit_count = conn.execute(
        "SELECT COUNT(*) FROM admin_audit_log WHERE action='mfa.recovery_code_used'"
    ).fetchone()[0]
    conn.execute("DROP TRIGGER reject_recovery_audit")
    conn.commit()
    conn.close()
    assert campus.recovery_code_hash(recovery_code) in stored
    assert audit_count == 0

    assert client.post("/admin/mfa/verify", data={"recovery_code": recovery_code}).status_code == 302


def test_recovery_code_regeneration_uses_current_key_and_audits(client, app):
    _, old_codes = _enroll_admin(client)
    response = client.post("/admin/mfa/recovery-codes")
    assert response.status_code == 200
    new_codes = re.findall(r"<code>([A-F0-9]{5}-[A-F0-9]{5})</code>", response.get_data(as_text=True))
    assert len(new_codes) == campus.RECOVERY_CODE_COUNT
    assert not set(old_codes).intersection(new_codes)
    record = _fetchone(
        "SELECT recovery_hashes,recovery_hash_key_id FROM admin_mfa WHERE username=?",
        (os.environ["ADMIN_USERNAME"],),
    )
    assert record["recovery_hash_key_id"] == campus.app.config["RECOVERY_CODE_HMAC_KEY_ID"]
    assert all(campus.recovery_code_hash(code) in record["recovery_hashes"] for code in new_codes)
    assert _fetchone(
        "SELECT COUNT(*) FROM admin_audit_log WHERE action='mfa.recovery_codes_regenerated'"
    )[0] == 1


def test_legacy_mfa_encryption_and_recovery_hashes_survive_key_migration(app, tmp_path):
    db_path = tmp_path / "legacy-mfa.db"
    secret = pyotp.random_base32()
    encrypted = campus.encrypt_totp_secret(secret)
    old_recovery_code = "ABCDE-12345"
    old_hash = hmac.new(
        campus.app.config["TOTP_ENCRYPTION_KEY"],
        old_recovery_code.replace("-", "").encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE admin_mfa(
             username TEXT PRIMARY KEY,secret_encrypted TEXT NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 0,recovery_hashes TEXT NOT NULL DEFAULT '[]'
           )"""
    )
    conn.execute(
        "INSERT INTO admin_mfa(username,secret_encrypted,enabled,recovery_hashes) VALUES(?,?,1,?)",
        (os.environ["ADMIN_USERNAME"], encrypted, json.dumps([old_hash])),
    )
    conn.commit()
    conn.close()

    old_path = app.config["DATABASE"]
    old_legacy_key = app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"]
    old_legacy_id = app.config["LEGACY_RECOVERY_CODE_HMAC_KEY_ID"]
    app.config.update(
        DATABASE=str(db_path),
        LEGACY_RECOVERY_CODE_HMAC_KEY=app.config["TOTP_ENCRYPTION_KEY"],
        LEGACY_RECOVERY_CODE_HMAC_KEY_ID="legacy-v1",
    )
    try:
        campus.init_db()
        record = _fetchone(
            "SELECT secret_encrypted,recovery_hash_key_id,last_totp_step FROM admin_mfa WHERE username=?",
            (os.environ["ADMIN_USERNAME"],),
        )
        assert record["secret_encrypted"] == encrypted
        assert campus.decrypt_totp_secret(record["secret_encrypted"]) == secret
        assert record["recovery_hash_key_id"] == "legacy-v1"
        assert record["last_totp_step"] == -1
        assert campus.consume_recovery_code(
            old_recovery_code, [old_hash], "legacy-v1"
        ) == []
        assert campus.consume_recovery_code(
            old_recovery_code, [old_hash], campus.app.config["RECOVERY_CODE_HMAC_KEY_ID"]
        ) is None
    finally:
        app.config["DATABASE"] = old_path
        app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"] = old_legacy_key
        app.config["LEGACY_RECOVERY_CODE_HMAC_KEY_ID"] = old_legacy_id


def test_mfa_migration_rejects_wrong_totp_key_without_changing_enrollment(app, tmp_path):
    db_path = tmp_path / "wrong-totp-key.db"
    encrypted = Fernet(Fernet.generate_key()).encrypt(b"JBSWY3DPEHPK3PXP").decode("ascii")
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE admin_mfa(
             username TEXT PRIMARY KEY,secret_encrypted TEXT NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 0,recovery_hashes TEXT NOT NULL DEFAULT '[]'
           )"""
    )
    conn.execute(
        "INSERT INTO admin_mfa(username,secret_encrypted,enabled) VALUES(?,?,1)",
        (os.environ["ADMIN_USERNAME"], encrypted),
    )
    conn.commit()
    conn.close()

    old_path = app.config["DATABASE"]
    app.config["DATABASE"] = str(db_path)
    try:
        with pytest.raises(RuntimeError, match="cannot decrypt an existing admin MFA secret"):
            campus.init_db()
        conn = sqlite3.connect(db_path)
        stored = conn.execute(
            "SELECT secret_encrypted FROM admin_mfa WHERE username=?",
            (os.environ["ADMIN_USERNAME"],),
        ).fetchone()[0]
        conn.close()
        assert stored == encrypted
    finally:
        app.config["DATABASE"] = old_path


def test_registered_mfa_keys_cannot_change_under_existing_key_ids(app):
    fingerprints = _fetchone(
        """SELECT
             (SELECT key_fingerprint FROM mfa_key_registry WHERE purpose='totp-encryption' AND key_id='v1'),
             (SELECT key_fingerprint FROM mfa_key_registry WHERE purpose='recovery-hmac' AND key_id=?)""",
        (app.config["RECOVERY_CODE_HMAC_KEY_ID"],),
    )
    assert fingerprints[0]
    assert fingerprints[1]
    assert fingerprints[0] != fingerprints[1]

    old_key = app.config["RECOVERY_CODE_HMAC_KEY"]
    app.config["RECOVERY_CODE_HMAC_KEY"] = bytes(value ^ 1 for value in old_key)
    try:
        with pytest.raises(RuntimeError, match="does not match its registered key ID"):
            campus.init_db()
    finally:
        app.config["RECOVERY_CODE_HMAC_KEY"] = old_key


def test_admin_routes_require_mfa_verified_session(client):
    assert client.get("/admin").status_code == 302
    with client.session_transaction() as sess:
        sess.update(role="admin", username=os.environ["ADMIN_USERNAME"])
    assert client.get("/admin").status_code == 302


def test_order_limit_rejects_more_than_ten_distinct_items(student, app, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    item_ids = [row[0] for row in conn.execute("SELECT id FROM menu ORDER BY id LIMIT 11")]
    conn.close()
    response = student.post("/order", json={
        "pickup_time": "5:00 PM",
        "location": "Block 1",
        "items": [{"id": item_id, "quantity": 1} for item_id in item_ids],
    })
    assert response.status_code == 400
    assert "10 distinct menu items" in response.get_json()["error"]


def test_student_cannot_modify_admin_order_status(student, app, create_order):
    order_id, _ = create_order
    response = student.put(f"/admin/orders/{order_id}/status", json={"status": "approved"})
    assert response.status_code == 302
    status = _fetchone("SELECT status FROM orders WHERE id=?", (order_id,))[0]
    assert status == "pending"


def test_pending_order_can_be_rejected_but_not_prepared(admin, app, create_order):
    order_id, _ = create_order
    with admin.session_transaction() as sess:
        sess.update(role="admin", username="pytest-admin", admin_mfa_verified=True)
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "rejected"}).status_code == 200
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "preparing"}).status_code == 409
    status = _fetchone("SELECT status FROM orders WHERE id=?", (order_id,))[0]
    assert status == "rejected"


def test_request_limit_and_security_headers(student, app):
    large_request = student.post(
        "/order", data="x" * (64 * 1024 + 1), content_type="application/json",
    )
    assert large_request.status_code == 413
    assert large_request.get_json() == {"error": "The request is too large."}

    response = student.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    policy = response.headers["Content-Security-Policy"]
    nonce = re.search(r"script-src 'self' 'nonce-([^']+)'", policy).group(1)
    assert f'<script nonce="{nonce}">' in response.get_data(as_text=True)


def test_generic_errors_do_not_expose_internal_details(app):
    error = RuntimeError("private internal detail")
    with app.test_request_context("/api/test-error"):
        api_response, api_status = campus.handle_unexpected_error(error)
    with app.test_request_context("/test-error"):
        html_response, html_status = campus.handle_unexpected_error(error)
    assert api_status == 500
    assert api_response.get_json() == {"error": "An internal error occurred. Please try again."}
    assert "private internal detail" not in html_response
    assert html_status == 500


def test_legacy_picked_up_status_migrates_to_collected(app):
    conn = campus.get_db()
    cur = conn.execute(
        """INSERT INTO orders
           (student_name,student_id,phone,order_time,pickup_time,total_amount,status)
           VALUES('Legacy','LEGACY','555-0100','2025-01-01T00:00:00Z','8:00 AM',20,'picked_up')"""
    )
    order_id = cur.lastrowid
    conn.commit()
    conn.close()
    campus.init_db()
    conn = campus.get_db()
    status = conn.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()[0]
    history = conn.execute(
        "SELECT from_status,to_status,actor_role FROM order_status_history WHERE order_id=?",
        (order_id,),
    ).fetchone()
    conn.close()
    assert status == "collected"
    assert tuple(history) == ("picked_up", "collected", "system")
