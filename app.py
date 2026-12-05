"""Campus Eats Flask application."""
from datetime import datetime, date
from functools import wraps
from pathlib import Path
from zoneinfo import ZoneInfo
import os
import sqlite3

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
INDIA = ZoneInfo("Asia/Kolkata")
PICKUP_SLOTS = (
    "8:00 AM", "8:30 AM", "9:00 AM", "9:30 AM", "10:00 AM", "10:30 AM",
    "12:00 PM", "12:30 PM", "1:00 PM", "1:30 PM", "2:00 PM",
    "4:00 PM", "4:30 PM", "5:00 PM",
)
STATUSES = {"pending", "preparing", "ready", "picked_up", "cancelled"}
CATEGORIES = {"Breakfast", "Main Course", "Snacks", "Beverages"}

secret = os.environ.get("SECRET_KEY")
if not secret:
    raise RuntimeError("SECRET_KEY is required. Set it in the environment; see .env.example.")
if not os.environ.get("ADMIN_USERNAME") or not os.environ.get("ADMIN_PASSWORD"):
    raise RuntimeError("ADMIN_USERNAME and ADMIN_PASSWORD are required environment variables.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secret,
    DATABASE=os.environ.get("DATABASE_PATH", str(BASE_DIR / "food_orders.db")),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_HTTPS", "0") == "1",
)
csrf = CSRFProtect(app)


def login_required_student(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "student":
            return redirect(url_for("student_login"))
        return view(*args, **kwargs)
    return wrapped


def login_required_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapped


def get_db():
    conn = sqlite3.connect(app.config["DATABASE"], timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS menu (
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
          description TEXT, price REAL NOT NULL, category TEXT NOT NULL,
          available BOOLEAN DEFAULT 1, image_url TEXT
        );
        CREATE TABLE IF NOT EXISTS orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT, student_name TEXT NOT NULL,
          student_id TEXT NOT NULL, phone TEXT NOT NULL, order_time TEXT NOT NULL,
          pickup_time TEXT NOT NULL, total_amount REAL NOT NULL,
          status TEXT DEFAULT 'pending', created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS order_items (
          id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL,
          menu_item_id INTEGER NOT NULL, quantity INTEGER NOT NULL, price REAL NOT NULL,
          item_name TEXT, FOREIGN KEY(order_id) REFERENCES orders(id),
          FOREIGN KEY(menu_item_id) REFERENCES menu(id)
        );
        CREATE TABLE IF NOT EXISTS students (
          id INTEGER PRIMARY KEY AUTOINCREMENT, student_id TEXT UNIQUE NOT NULL,
          name TEXT NOT NULL, phone TEXT NOT NULL, password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
    """)
    # Idempotent schema migrations preserve the existing database and order history.
    migrations = {
        "orders": {"location": "TEXT DEFAULT ''", "pickup_date": "TEXT"},
        "order_items": {"item_name": "TEXT"},
    }
    for table, cols in migrations.items():
        existing = {row[1] for row in cur.execute(f"PRAGMA table_info({table})")}
        for name, definition in cols.items():
            if name not in existing:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    # Preserve the item label when a menu item is later retired.
    cur.execute("UPDATE order_items SET item_name=(SELECT name FROM menu WHERE menu.id=order_items.menu_item_id) WHERE item_name IS NULL")
    # Upgrade legacy plaintext student passwords once. Werkzeug hashes are prefixed.
    for row in cur.execute("SELECT id, password FROM students").fetchall():
        password = row["password"] or ""
        if not password.startswith(("scrypt:", "pbkdf2:")):
            cur.execute("UPDATE students SET password=? WHERE id=?", (generate_password_hash(password), row["id"]))
    if cur.execute("SELECT COUNT(*) FROM menu").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO menu (name, description, price, category, image_url) VALUES (?, ?, ?, ?, ?)",
            [
                ("Veg Biryani", "Aromatic basmati rice with vegetables", 80, "Main Course", ""),
                ("Chicken Biryani", "Spicy chicken biryani with raita", 120, "Main Course", ""),
                ("Paneer Tikka", "Grilled paneer with spices", 100, "Snacks", ""),
                ("Samosa (2 pcs)", "Crispy fried samosas with chutney", 30, "Snacks", ""),
                ("Dosa", "South Indian crispy dosa", 60, "Breakfast", ""),
                ("Idli (4 pcs)", "Steamed rice cakes with sambhar", 40, "Breakfast", ""),
                ("Thali", "Complete meal with rice, roti, dal, sabzi", 90, "Main Course", ""),
                ("Sandwich", "Grilled vegetable sandwich", 50, "Snacks", ""),
                ("Chai", "Hot Indian tea", 15, "Beverages", ""),
                ("Coffee", "Hot coffee", 20, "Beverages", ""),
                ("Pasta", "Italian style pasta with vegetables", 70, "Main Course", ""),
                ("Burger", "Veg burger with fries", 80, "Snacks", ""),
            ],
        )
    conn.commit()
    conn.close()


def form_error(message, status=400):
    return jsonify({"error": message}), status


@app.context_processor
def csrf_context():
    from flask_wtf.csrf import generate_csrf
    return {"csrf_token": generate_csrf}


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    if session.get("role") == "student":
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        sid, password = request.form.get("student_id", "").strip(), request.form.get("password", "")
        conn = get_db()
        student = conn.execute("SELECT * FROM students WHERE student_id=?", (sid,)).fetchone()
        valid = False
        if student:
            try:
                valid = check_password_hash(student["password"], password)
            except (ValueError, TypeError):
                valid = False
        if student and not valid and student["password"] == password:
            valid = True
            conn.execute("UPDATE students SET password=? WHERE id=?", (generate_password_hash(password), student["id"]))
            conn.commit()
        conn.close()
        if valid:
            session.clear()
            session.update(role="student", student_id=student["student_id"], student_name=student["name"], phone=student["phone"])
            return redirect(url_for("index"))
        error = "Invalid Student ID or password."
    return render_template("student_login.html", error=error)


@app.route("/student/register", methods=["GET", "POST"])
def student_register():
    if session.get("role") == "student":
        return redirect(url_for("index"))
    error = success = None
    if request.method == "POST":
        name, sid = request.form.get("name", "").strip(), request.form.get("student_id", "").strip()
        phone, password = request.form.get("phone", "").strip(), request.form.get("password", "")
        if not all((name, sid, phone, password, request.form.get("confirm_password", ""))):
            error = "All fields are required."
        elif password != request.form.get("confirm_password"):
            error = "Passwords do not match."
        else:
            conn = get_db()
            try:
                conn.execute("INSERT INTO students (student_id,name,phone,password) VALUES (?,?,?,?)",
                             (sid, name, phone, generate_password_hash(password)))
                conn.commit()
                success = "Account created! You can now log in."
            except sqlite3.IntegrityError:
                error = "Student ID already registered."
            finally:
                conn.close()
    return render_template("student_register.html", error=error, success=success)


@app.route("/student/logout")
def student_logout():
    session.clear()
    return redirect(url_for("student_login"))


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("role") == "admin":
        return redirect(url_for("admin"))
    error = None
    if request.method == "POST":
        if (request.form.get("username", "") == os.environ["ADMIN_USERNAME"] and
                request.form.get("password", "") == os.environ["ADMIN_PASSWORD"]):
            session.clear()
            session.update(role="admin", username=os.environ["ADMIN_USERNAME"])
            return redirect(url_for("admin"))
        error = "Invalid username or password."
    return render_template("admin_login.html", error=error)


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/")
@login_required_student
def index():
    return render_template("index.html", student_name=session.get("student_name", ""),
                           student_id=session.get("student_id", ""), phone=session.get("phone", ""),
                           pickup_slots=PICKUP_SLOTS, pickup_date=date.today().isoformat())


@app.route("/admin")
@login_required_admin
def admin():
    return render_template("admin.html", pickup_slots=PICKUP_SLOTS)


@app.route("/menu")
@login_required_student
def get_menu():
    conn = get_db()
    items = [dict(row) for row in conn.execute("SELECT * FROM menu WHERE available=1 ORDER BY category,name")]
    conn.close()
    return jsonify(items)


@app.route("/order", methods=["POST"])
@login_required_student
def place_order():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return form_error("A JSON object is required.")
    items = data.get("items")
    if not isinstance(items, list) or not items:
        return form_error("Choose at least one menu item.")
    normalized = {}
    try:
        for item in items:
            if not isinstance(item, dict):
                raise ValueError
            item_id, quantity = int(item.get("id")), item.get("quantity")
            if isinstance(quantity, bool) or not isinstance(quantity, int) or not 1 <= quantity <= 20:
                return form_error("Each quantity must be an integer from 1 to 20.")
            normalized[item_id] = normalized.get(item_id, 0) + quantity
            if normalized[item_id] > 20:
                return form_error("Each item quantity must be 20 or less.")
    except (ValueError, TypeError):
        return form_error("Menu item IDs and quantities must be valid integers.")
    pickup = data.get("pickup_time")
    if pickup not in PICKUP_SLOTS:
        return form_error("Choose a valid pickup time.")
    pickup_date = data.get("pickup_date") or date.today().isoformat()
    try:
        slot_day = date.fromisoformat(pickup_date)
    except (ValueError, TypeError):
        return form_error("Choose a valid pickup date.")
    if slot_day < date.today() or (slot_day - date.today()).days > 30:
        return form_error("Pickup date must be within the next 30 days.")
    location = str(data.get("location", "")).strip()
    if not location or len(location) > 200:
        return form_error("A valid pickup location is required.")

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        placeholders = ",".join("?" for _ in normalized)
        rows = conn.execute(f"SELECT * FROM menu WHERE available=1 AND id IN ({placeholders})", tuple(normalized)).fetchall()
        menu = {row["id"]: row for row in rows}
        if len(menu) != len(normalized):
            conn.rollback()
            return form_error("One or more menu items are unavailable.")
        count = conn.execute("SELECT COUNT(*) FROM orders WHERE pickup_date=? AND pickup_time=? AND status!='cancelled'",
                             (slot_day.isoformat(), pickup)).fetchone()[0]
        limit = conn.execute("SELECT value FROM settings WHERE key='slot_limit'").fetchone()
        slot_limit = int(limit[0]) if limit else 20
        if count >= slot_limit:
            conn.rollback()
            return form_error("That pickup slot is full. Please choose another.", 409)
        total = sum(menu[i]["price"] * quantity for i, quantity in normalized.items())
        now = datetime.now(INDIA).isoformat()
        cur = conn.execute("INSERT INTO orders (student_name,student_id,phone,order_time,pickup_time,total_amount,location,pickup_date) VALUES (?,?,?,?,?,?,?,?)",
                           (session["student_name"], session["student_id"], session["phone"], now,
                            pickup, total, location, slot_day.isoformat()))
        order_id = cur.lastrowid
        for item_id, quantity in normalized.items():
            conn.execute("INSERT INTO order_items (order_id,menu_item_id,quantity,price,item_name) VALUES (?,?,?,?,?)",
                         (order_id, item_id, quantity, menu[item_id]["price"], menu[item_id]["name"]))
        conn.commit()
        return jsonify(success=True, orderId=order_id, totalAmount=total)
    except sqlite3.Error:
        conn.rollback()
        return form_error("The order could not be saved. Please try again.", 400)
    finally:
        conn.close()


@app.route("/my-orders")
@login_required_student
def my_orders():
    return render_template("my_orders.html", student_name=session["student_name"], student_id=session["student_id"])


@app.route("/my-orders/data")
@login_required_student
def my_orders_data():
    conn = get_db()
    rows = conn.execute("""SELECT o.*, GROUP_CONCAT(COALESCE(oi.item_name,m.name) || ' x' || oi.quantity, ', ') items
      FROM orders o LEFT JOIN order_items oi ON o.id=oi.order_id
      LEFT JOIN menu m ON oi.menu_item_id=m.id WHERE o.student_id=?
      GROUP BY o.id ORDER BY o.created_at DESC""", (session["student_id"],)).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/my-orders/<int:order_id>/cancel", methods=["POST"])
@login_required_student
def cancel_order(order_id):
    conn = get_db()
    cur = conn.execute("UPDATE orders SET status='cancelled' WHERE id=? AND student_id=? AND status='pending'",
                       (order_id, session["student_id"]))
    conn.commit()
    conn.close()
    if cur.rowcount != 1:
        return form_error("Order not found or it can no longer be cancelled.", 409)
    return jsonify(success=True)


@app.route("/admin/orders")
@login_required_admin
def get_orders():
    conn = get_db()
    rows = conn.execute("""SELECT o.*, GROUP_CONCAT(COALESCE(oi.item_name,m.name) || ' x' || oi.quantity, ', ') items
      FROM orders o LEFT JOIN order_items oi ON o.id=oi.order_id
      LEFT JOIN menu m ON oi.menu_item_id=m.id GROUP BY o.id ORDER BY o.created_at DESC""").fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/admin/orders/<int:order_id>/status", methods=["PUT"])
@login_required_admin
def update_order_status(order_id):
    data = request.get_json(silent=True)
    status = data.get("status") if isinstance(data, dict) else None
    if status not in STATUSES - {"cancelled"}:
        return form_error("Choose a valid order status.")
    conn = get_db()
    cur = conn.execute("UPDATE orders SET status=? WHERE id=?", (status, order_id))
    conn.commit()
    conn.close()
    if cur.rowcount != 1:
        return form_error("Order not found.", 404)
    return jsonify(success=True)


@app.route("/admin/menu", methods=["GET", "POST"])
@login_required_admin
def admin_menu():
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute("SELECT * FROM menu ORDER BY category,name").fetchall()
        conn.close()
        return jsonify([dict(row) for row in rows])
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        conn.close()
        return form_error("A JSON object is required.")
    name, description = str(data.get("name", "")).strip(), str(data.get("description", "")).strip()
    category, image_url = str(data.get("category", "")).strip(), str(data.get("image_url", "")).strip()
    try:
        price = float(data.get("price"))
    except (TypeError, ValueError):
        price = 0
    if not name or len(name) > 100 or category not in CATEGORIES or not 0 < price <= 100000:
        conn.close()
        return form_error("Name, a positive price, and a valid category are required.")
    cur = conn.execute("INSERT INTO menu (name,description,price,category,image_url) VALUES (?,?,?,?,?)",
                       (name, description[:500], price, category, image_url[:500]))
    conn.commit()
    item_id = cur.lastrowid
    conn.close()
    return jsonify(success=True, id=item_id), 201


@app.route("/admin/menu/<int:item_id>", methods=["PUT", "DELETE"])
@login_required_admin
def edit_menu_item(item_id):
    conn = get_db()
    if request.method == "DELETE":
        cur = conn.execute("UPDATE menu SET available=0 WHERE id=?", (item_id,))
    else:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            conn.close()
            return form_error("A JSON object is required.")
        name, description = str(data.get("name", "")).strip(), str(data.get("description", "")).strip()
        category, image_url = str(data.get("category", "")).strip(), str(data.get("image_url", "")).strip()
        try:
            price = float(data.get("price"))
        except (TypeError, ValueError):
            price = 0
        if not name or len(name) > 100 or category not in CATEGORIES or not 0 < price <= 100000:
            conn.close()
            return form_error("Name, a positive price, and a valid category are required.")
        cur = conn.execute("UPDATE menu SET name=?,description=?,price=?,category=?,image_url=? WHERE id=?",
                           (name, description[:500], price, category, image_url[:500], item_id))
    conn.commit()
    conn.close()
    if cur.rowcount != 1:
        return form_error("Menu item not found.", 404)
    return jsonify(success=True)


@app.route("/admin/analytics")
@login_required_admin
def analytics():
    days = request.args.get("days", "7")
    if days not in {"7", "30"}:
        return form_error("Days must be 7 or 30.")
    conn = get_db()
    start = (date.today() - __import__("datetime").timedelta(days=int(days) - 1)).isoformat()
    daily = conn.execute("SELECT substr(order_time,1,10) day, SUM(total_amount) revenue FROM orders WHERE status='picked_up' AND substr(order_time,1,10)>=? GROUP BY day ORDER BY day", (start,)).fetchall()
    best = conn.execute("""SELECT COALESCE(oi.item_name,m.name) name,SUM(oi.quantity) quantity FROM order_items oi
      JOIN orders o ON o.id=oi.order_id LEFT JOIN menu m ON m.id=oi.menu_item_id
      WHERE o.status='picked_up' AND substr(o.order_time,1,10)>=? GROUP BY oi.menu_item_id, name ORDER BY quantity DESC LIMIT 10""", (start,)).fetchall()
    slots = conn.execute("SELECT pickup_time,COUNT(*) count FROM orders WHERE status='picked_up' AND pickup_date>=? GROUP BY pickup_time ORDER BY count DESC LIMIT 10", (start,)).fetchall()
    conn.close()
    return jsonify(days=int(days), daily=[dict(r) for r in daily], best_sellers=[dict(r) for r in best], busiest_slots=[dict(r) for r in slots])


@app.route("/admin/slot-limit", methods=["PUT"])
@login_required_admin
def update_slot_limit():
    data = request.get_json(silent=True)
    value = data.get("limit") if isinstance(data, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 500:
        return form_error("Slot limit must be an integer from 1 to 500.")
    conn = get_db()
    conn.execute("INSERT INTO settings(key,value) VALUES('slot_limit',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(value),))
    conn.commit()
    conn.close()
    return jsonify(success=True, limit=value)


# Initialize tables on import so WSGI servers and the development server share startup behavior.
init_db()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0").lower() in {"1", "true", "yes"}
    app.run(debug=debug, host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
