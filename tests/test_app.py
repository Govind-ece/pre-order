import sqlite3
from concurrent.futures import ThreadPoolExecutor

from werkzeug.security import check_password_hash

import app as campus


def test_order_uses_session_identity_and_server_prices(student, app, create_order):
    order_id, item_id = create_order
    conn = campus.get_db()
    order = conn.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    item = conn.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,)).fetchone()
    menu_price = conn.execute("SELECT price FROM menu WHERE id=?", (item_id,)).fetchone()[0]
    conn.close()
    assert order["student_id"] == "S100"
    assert order["student_name"] == "Test Student"
    assert order["phone"] == "+1-202-555-0100"
    assert item["quantity"] == 2
    assert order["total_amount"] == menu_price * 2
    assert order["order_time"].endswith("Z")


def test_invalid_order_payloads_save_nothing(student, app, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    base = {
        "pickup_time": "5:00 PM", "location": "Block 1",
        "idempotency_key": "invalid-order-payload-key",
        "items": [{"id": 1, "quantity": 1}],
    }
    for quantity in (0, -1, 21, "many", 1.5):
        payload = {**base, "items": [{"id": 1, "quantity": quantity}]}
        assert student.post("/order", json=payload).status_code == 400
    assert student.post("/order", data="[]", content_type="application/json").status_code == 400
    assert student.post("/order", json={**base, "pickup_time": "1:00 AM"}).status_code == 400
    assert student.post("/order", json={**base, "location": ""}).status_code == 400
    conn = campus.get_db()
    assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0
    conn.close()


def test_capacity_limit_and_cancel_release_slot(student, app, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    conn.execute("INSERT INTO settings(key,value) VALUES('slot_limit','1')")
    item_id = conn.execute("SELECT id FROM menu WHERE available=1 LIMIT 1").fetchone()[0]
    conn.commit()
    conn.close()
    payload = {
        "pickup_time": "5:00 PM", "location": "Block 1",
        "idempotency_key": "capacity-limit-first-order",
        "items": [{"id": item_id, "quantity": 1}],
    }
    first = student.post("/order", json=payload)
    assert first.status_code == 200
    replay = student.post("/order", json=payload)
    assert replay.status_code == 200
    assert replay.get_json()["orderId"] == first.get_json()["orderId"]
    full_slot_request = {**payload, "idempotency_key": "capacity-limit-new-order"}
    assert student.post("/order", json=full_slot_request).status_code == 409
    order_id = first.get_json()["orderId"]
    assert student.post(f"/my-orders/{order_id}/cancel").status_code == 200
    assert student.post("/order", json=full_slot_request).status_code == 200


def test_order_idempotency_replays_only_the_same_request(student, app, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    item_id = conn.execute("SELECT id FROM menu WHERE available=1 LIMIT 1").fetchone()[0]
    conn.close()
    payload = {
        "pickup_time": "5:00 PM",
        "location": "Block 1",
        "idempotency_key": "same-order-request-idempotency-key",
        "items": [{"id": item_id, "quantity": 1}],
    }
    first = student.post("/order", json=payload)
    replay = student.post("/order", json=payload)
    changed = student.post(
        "/order",
        json={**payload, "location": "Block 2"},
    )
    conn = campus.get_db()
    saved_orders = conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
    conn.close()
    assert first.status_code == replay.status_code == 200
    assert replay.get_json()["orderId"] == first.get_json()["orderId"]
    assert changed.status_code == 409
    assert saved_orders == 1


def test_order_requires_idempotency_key(student):
    response = student.post("/order", json={
        "pickup_time": "5:00 PM",
        "location": "Block 1",
        "items": [{"id": 1, "quantity": 1}],
    })
    assert response.status_code == 400
    assert "idempotency" in response.get_json()["error"].lower()


def test_concurrent_orders_respect_slot_capacity(app, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    conn.execute("INSERT INTO settings(key,value) VALUES('slot_limit','1')")
    item_id = conn.execute("SELECT id FROM menu WHERE available=1 LIMIT 1").fetchone()[0]
    conn.commit()
    conn.close()
    payload = {
        "pickup_time": "5:00 PM", "location": "Block 1",
        "items": [{"id": item_id, "quantity": 1}],
    }

    def place(student_id):
        client = campus.app.test_client()
        with client.session_transaction() as sess:
            sess.update(role="student", student_id=student_id)
        return client.post(
            "/order",
            json={**payload, "idempotency_key": f"concurrent-order-{student_id}"},
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(place, ("S301", "S302")))
    assert sorted(outcomes) == [200, 409]


def test_concurrent_order_retries_with_same_idempotency_key_create_one_order(app, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    item_id = conn.execute("SELECT id FROM menu WHERE available=1 LIMIT 1").fetchone()[0]
    conn.close()
    payload = {
        "pickup_time": "5:00 PM",
        "location": "Block 1",
        "idempotency_key": "concurrent-same-idempotency-key",
        "items": [{"id": item_id, "quantity": 1}],
    }

    def place(_):
        client = campus.app.test_client()
        with client.session_transaction() as sess:
            sess.update(role="student", student_id="S301")
        response = client.post("/order", json=payload)
        return response.status_code, response.get_json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(place, (1, 2)))

    assert [status for status, _ in outcomes] == [200, 200]
    assert outcomes[0][1]["orderId"] == outcomes[1][1]["orderId"]
    conn = campus.get_db()
    assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 1
    conn.close()


def test_sales_analytics_counts_only_collected_orders(app, student, monkeypatch):
    monkeypatch.setattr(campus, "available_pickup_slots", lambda: ["5:00 PM"])
    conn = campus.get_db()
    item_id, price = conn.execute("SELECT id,price FROM menu WHERE available=1 LIMIT 1").fetchone()
    conn.close()
    response = student.post("/order", json={"pickup_time":"5:00 PM","location":"Block 1",
        "idempotency_key":"analytics-order-key",
        "items":[{"id":item_id,"quantity":2}]})
    assert response.status_code == 200
    order_id = response.get_json()["orderId"]
    conn = campus.get_db()
    conn.execute("UPDATE orders SET status='collected' WHERE id=?", (order_id,))
    conn.commit()
    conn.close()
    admin_client = campus.app.test_client()
    with admin_client.session_transaction() as sess:
        sess.update(role="admin", username="pytest-admin", admin_mfa_verified=True)
    data = admin_client.get("/admin/analytics?days=7").get_json()
    assert sum(day["revenue"] for day in data["daily"]) == price * 2
    assert data["best_sellers"][0]["quantity"] == 2
    assert data["busiest_slots"][0]["count"] == 1


def test_status_validation_and_not_found(admin, app, create_order):
    order_id, _ = create_order
    with admin.session_transaction() as sess:
        sess.update(role="admin", username="pytest-admin", admin_mfa_verified=True)
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "paid"}).status_code == 400
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": []}).status_code == 400
    assert admin.put("/admin/orders/999999/status", json={"status": "ready"}).status_code == 404
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "ready"}).status_code == 409
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "approved"}).status_code == 200
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "preparing"}).status_code == 200
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "ready"}).status_code == 200
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "collected"}).status_code == 200
    assert admin.put(f"/admin/orders/{order_id}/status", json={"status": "preparing"}).status_code == 409
    conn = campus.get_db()
    history = conn.execute("SELECT COUNT(*) FROM order_status_history WHERE order_id=?", (order_id,)).fetchone()[0]
    audit = conn.execute(
        "SELECT action,before_json,after_json FROM admin_audit_log WHERE target_type='order' AND target_id=?",
        (str(order_id),),
    ).fetchall()
    conn.close()
    assert history == 5
    assert len(audit) == 4
    assert all(entry["action"] == "order.status_changed" for entry in audit)


def test_order_cancellation_checks_owner_and_state(student, client, app, create_order):
    order_id, _ = create_order
    with client.session_transaction() as sess:
        sess.update(role="student", student_id="S200")
    assert client.post(f"/my-orders/{order_id}/cancel").status_code == 409
    with student.session_transaction() as sess:
        sess["student_id"] = "S100"
    order_id, _ = create_order.__wrapped__(None, student, None) if False else (order_id, None)
    conn = campus.get_db()
    conn.execute("UPDATE orders SET status='preparing' WHERE id=?", (order_id,))
    conn.commit()
    conn.close()
    assert student.post(f"/my-orders/{order_id}/cancel").status_code == 409


def test_rating_is_for_owned_collected_order_once(student, app, create_order):
    order_id, item_id = create_order
    conn = campus.get_db()
    conn.execute("UPDATE orders SET status='collected' WHERE id=?", (order_id,))
    conn.commit()
    conn.close()
    body = {"menu_item_id": item_id, "rating": 5, "comment": "Good"}
    assert student.post(f"/my-orders/{order_id}/ratings", json=body).status_code == 200
    assert student.post(f"/my-orders/{order_id}/ratings", json=body).status_code == 409
    assert student.post(f"/my-orders/999999/ratings", json=body).status_code == 403


def test_csrf_rejects_write_without_token(client, app, monkeypatch):
    app.config["WTF_CSRF_ENABLED"] = True
    with client.session_transaction() as sess:
        sess.update(role="student", student_id="S100")
    response = client.post("/order", json={"items": [{"id": 1, "quantity": 1}]})
    assert response.status_code == 400


def test_student_and_admin_pages_render(client, app):
    with client.session_transaction() as sess:
        sess.update(role="student", student_id="S100")
    assert client.get("/").status_code == 200
    assert client.get("/menu").status_code == 200
    assert client.get("/my-orders").status_code == 200
    with client.session_transaction() as sess:
        sess.update(role="admin", username="pytest-admin", admin_mfa_verified=True)
    assert client.get("/admin").status_code == 200
    assert client.get("/admin/orders").status_code == 200
    assert client.get("/admin/menu").status_code == 200
    assert client.get("/admin/analytics?days=7").status_code == 200


def test_student_name_is_escaped_in_rendered_page(client):
    conn = campus.get_db()
    conn.execute("UPDATE students SET name=? WHERE student_id='S100'", ("<img src=x onerror=alert(1)>",))
    conn.commit()
    conn.close()
    with client.session_transaction() as sess:
        sess.update(role="student", student_id="S100")
    page = client.get("/").get_data(as_text=True)
    assert "&lt;img src=x onerror=alert(1)&gt;" in page
    assert '<input type="text" id="student_name" value="<img' not in page


def test_legacy_plaintext_password_migrates_once(app, tmp_path):
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE students(id INTEGER PRIMARY KEY,student_id TEXT UNIQUE,name TEXT,phone TEXT,password TEXT)")
    conn.execute("INSERT INTO students VALUES(1,'OLD1','Legacy Student','+1-202-555-0101','plain-password')")
    conn.execute("""CREATE TABLE orders(id INTEGER PRIMARY KEY,student_name TEXT,student_id TEXT,phone TEXT,
        order_time TEXT,pickup_time TEXT,total_amount REAL,status TEXT,created_at TEXT)""")
    conn.execute("INSERT INTO orders VALUES(1,'Legacy Student','OLD1','+1-202-555-0101','2025-01-10T02:00:00','8:00 AM',20,'pending','2025-01-10 02:00:00')")
    conn.commit()
    conn.close()
    old_path = app.config["DATABASE"]
    app.config["DATABASE"] = str(db_path)
    try:
        campus.init_db()
        conn = campus.get_db()
        stored = conn.execute("SELECT password FROM students WHERE student_id='OLD1'").fetchone()[0]
        assert stored != "plain-password"
        assert check_password_hash(stored, "plain-password")
        migrated_order = conn.execute("SELECT order_time,pickup_date FROM orders WHERE id=1").fetchone()
        conn.close()
        assert migrated_order[0] == "2025-01-09T20:30:00Z"
        assert migrated_order[1] == "2025-01-10"
        campus.init_db()
        conn = campus.get_db()
        assert conn.execute("SELECT password FROM students WHERE student_id='OLD1'").fetchone()[0] == stored
        conn.close()
    finally:
        app.config["DATABASE"] = old_path
