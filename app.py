"""Campus Eats Flask application."""
from datetime import datetime, date, timedelta, timezone
from functools import wraps
from collections import defaultdict, deque
import base64
import click
import hashlib
import hmac
import json
from pathlib import Path
import os
import re
import secrets
import sqlite3
import threading
import time

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from email_validator import EmailNotValidError, validate_email
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from email_delivery import EmailMessage, email_backend_from_environment

BASE_DIR = Path(__file__).resolve().parent

# On Render the persistent disk is mounted at /data; fall back to local for dev.
_data_dir = Path("/data") if Path("/data").is_dir() else BASE_DIR
INDIA = timezone(timedelta(hours=5, minutes=30), "Asia/Kolkata")
PICKUP_SLOTS = (
    "8:00 AM", "8:30 AM", "9:00 AM", "9:30 AM", "10:00 AM", "10:30 AM",
    "12:00 PM", "12:30 PM", "1:00 PM", "1:30 PM", "2:00 PM",
    "4:00 PM", "4:30 PM", "5:00 PM",
)
STATUSES = {"pending", "approved", "preparing", "ready", "collected", "rejected", "cancelled"}
ORDER_TRANSITIONS = {
    "pending": {"approved", "rejected"},
    "approved": {"preparing"},
    "preparing": {"ready"},
    "ready": {"collected"},
    "collected": set(),
    "rejected": set(),
    "cancelled": set(),
}
CATEGORIES = {"Breakfast", "Main Course", "Snacks", "Beverages"}
RATE_LIMIT_WINDOW_SECONDS = 15 * 60
ADMIN_MFA_PENDING_SECONDS = 10 * 60
RECOVERY_CODE_COUNT = 10
DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))

# Load local development settings without another dependency. Process variables
# take precedence over values in .env.
env_file = BASE_DIR / ".env"
if env_file.exists():
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))

secret = os.environ.get("SECRET_KEY")
if not secret or secret.startswith("replace-"):
    raise RuntimeError("SECRET_KEY is required. Set it in the environment; see .env.example.")
if (not os.environ.get("ADMIN_USERNAME") or not os.environ.get("ADMIN_PASSWORD") or
        os.environ["ADMIN_USERNAME"].startswith("replace-") or os.environ["ADMIN_PASSWORD"].startswith("replace-")):
    raise RuntimeError("ADMIN_USERNAME and ADMIN_PASSWORD are required environment variables.")
totp_encryption_key = os.environ.get("TOTP_ENCRYPTION_KEY")
if not totp_encryption_key or totp_encryption_key.startswith("replace-"):
    raise RuntimeError("TOTP_ENCRYPTION_KEY is required. Set it outside source control.")
recovery_hmac_key = os.environ.get("RECOVERY_CODE_HMAC_KEY")
if not recovery_hmac_key or recovery_hmac_key.startswith("replace-"):
    raise RuntimeError("RECOVERY_CODE_HMAC_KEY is required. Set it outside source control.")


def decode_32_byte_key(value, name):
    try:
        decoded = base64.urlsafe_b64decode(value.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise RuntimeError(f"{name} must be a URL-safe base64-encoded 32-byte key.") from None
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode("ascii") != value:
        raise RuntimeError(f"{name} must be a URL-safe base64-encoded 32-byte key.")
    return decoded


totp_key_material = decode_32_byte_key(totp_encryption_key, "TOTP_ENCRYPTION_KEY")
recovery_key_material = decode_32_byte_key(recovery_hmac_key, "RECOVERY_CODE_HMAC_KEY")
if totp_key_material == recovery_key_material:
    raise RuntimeError("TOTP_ENCRYPTION_KEY and RECOVERY_CODE_HMAC_KEY must be different keys.")
legacy_recovery_hmac_key = os.environ.get("LEGACY_RECOVERY_CODE_HMAC_KEY")
legacy_recovery_hmac_key_id = os.environ.get("LEGACY_RECOVERY_CODE_HMAC_KEY_ID", "legacy-v1")
recovery_hmac_key_id = os.environ.get("RECOVERY_CODE_HMAC_KEY_ID", "v2")
if not recovery_hmac_key_id or recovery_hmac_key_id == legacy_recovery_hmac_key_id:
    raise RuntimeError("RECOVERY_CODE_HMAC_KEY_ID must be set and distinct from the legacy key ID.")
if legacy_recovery_hmac_key:
    try:
        legacy_recovery_key_material = decode_32_byte_key(
            legacy_recovery_hmac_key, "LEGACY_RECOVERY_CODE_HMAC_KEY"
        )
        Fernet(legacy_recovery_hmac_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise RuntimeError("LEGACY_RECOVERY_CODE_HMAC_KEY must be a valid prior Fernet key.") from None
    if legacy_recovery_key_material == recovery_key_material:
        raise RuntimeError("Legacy and current recovery-code HMAC keys must be distinct.")

app_environment, email_backend_name, email_backend = email_backend_from_environment()
public_base_url = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
if app_environment == "production" and not public_base_url.startswith("https://"):
    raise RuntimeError("Production requires an HTTPS PUBLIC_BASE_URL.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secret,
    DATABASE=os.environ.get("DATABASE_PATH", str(BASE_DIR / "food_orders.db")),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("FLASK_HTTPS", "0") == "1" or
                           os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_REFRESH_EACH_REQUEST=True,
    MAX_CONTENT_LENGTH=64 * 1024,
    ADMIN_USERNAME=os.environ["ADMIN_USERNAME"],
    ADMIN_PASSWORD=os.environ["ADMIN_PASSWORD"],
    TOTP_ENCRYPTION_KEY=totp_encryption_key.encode("ascii"),
    RECOVERY_CODE_HMAC_KEY=recovery_key_material,
    RECOVERY_CODE_HMAC_KEY_ID=recovery_hmac_key_id,
    LEGACY_RECOVERY_CODE_HMAC_KEY=(
        legacy_recovery_hmac_key.encode("ascii") if legacy_recovery_hmac_key else None
    ),
    LEGACY_RECOVERY_CODE_HMAC_KEY_ID=legacy_recovery_hmac_key_id,
    APP_ENV=app_environment,
    EMAIL_BACKEND=email_backend_name,
    EMAIL_FROM_ADDRESS=os.environ.get("EMAIL_FROM_ADDRESS", ""),
    AWS_REGION=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION", ""),
    PUBLIC_BASE_URL=public_base_url,
    EMAIL_VERIFICATION_TOKEN_MINUTES=30,
)
Fernet(app.config["TOTP_ENCRYPTION_KEY"])
csrf = CSRFProtect(app)


class InMemoryRateLimiter:
    def __init__(self):
        self._attempts = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, scope, client, limit, now=None):
        now = time.monotonic() if now is None else now
        key = (scope, client)
        with self._lock:
            for stale_key in list(self._attempts):
                events = self._attempts[stale_key]
                while events and now - events[0] >= RATE_LIMIT_WINDOW_SECONDS:
                    events.popleft()
                if not events:
                    del self._attempts[stale_key]
            events = self._attempts[key]
            if len(events) >= limit:
                return False
            events.append(now)
            return True

    def clear(self, scope, client):
        with self._lock:
            self._attempts.pop((scope, client), None)

    def reset(self):
        with self._lock:
            self._attempts.clear()


login_rate_limiter = InMemoryRateLimiter()


def login_required_student(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        student_id = session.get("student_id")
        if session.get("role") != "student" or not student_id:
            session.clear()
            return redirect(url_for("student_login"))
        conn = get_db()
        try:
            student = conn.execute(
                "SELECT email,email_verified FROM students WHERE student_id=?",
                (student_id,),
            ).fetchone()
        finally:
            conn.close()
        if not student or not student["email"] or not student["email_verified"]:
            session.clear()
            return redirect(url_for("student_login"))
        return view(*args, **kwargs)
    return wrapped


def login_required_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin" or session.get("admin_mfa_verified") is not True:
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapped


def client_ip():
    return request.remote_addr or "unknown"


def refresh_session(permanent=True, **values):
    session.clear()
    session.update(values)
    session["session_nonce"] = secrets.token_urlsafe(32)
    session.permanent = permanent


def constant_time_equal(candidate, expected):
    if not isinstance(candidate, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def normalize_student_email(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return validate_email(value.strip(), check_deliverability=False).normalized.casefold()
    except EmailNotValidError:
        return None


def create_student_verification_token(conn, student_id):
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    conn.execute(
        """INSERT INTO student_email_verifications
           (student_id,token_hash,created_at,expires_at,consumed_at)
           VALUES(?,?,?,?,NULL)
           ON CONFLICT(student_id) DO UPDATE SET
             token_hash=excluded.token_hash,created_at=excluded.created_at,
             expires_at=excluded.expires_at,consumed_at=NULL""",
        (
            student_id,
            hashlib.sha256(token.encode("ascii")).hexdigest(),
            now.isoformat().replace("+00:00", "Z"),
            (now + timedelta(minutes=app.config["EMAIL_VERIFICATION_TOKEN_MINUTES"]))
            .isoformat().replace("+00:00", "Z"),
        ),
    )
    return token


def deliver_student_verification_email(recipient, token):
    base_url = app.config["PUBLIC_BASE_URL"] or "http://localhost:5000"
    verification_url = f"{base_url}{url_for('verify_student_email')}#{token}"
    body = render_template(
        "emails/student_verification.txt",
        verification_url=verification_url,
        expires_minutes=app.config["EMAIL_VERIFICATION_TOKEN_MINUTES"],
    )
    email_backend.send(
        EmailMessage(
            recipient=recipient,
            subject="Verify your Campus Eats email",
            text_body=body,
        )
    )


def encrypt_totp_secret(secret_value):
    return Fernet(app.config["TOTP_ENCRYPTION_KEY"]).encrypt(secret_value.encode("ascii")).decode("ascii")


def decrypt_totp_secret(encrypted_value):
    return Fernet(app.config["TOTP_ENCRYPTION_KEY"]).decrypt(encrypted_value.encode("ascii")).decode("ascii")


def recovery_hmac_key_for(key_id):
    if key_id == app.config["RECOVERY_CODE_HMAC_KEY_ID"]:
        return app.config["RECOVERY_CODE_HMAC_KEY"]
    if (key_id == app.config["LEGACY_RECOVERY_CODE_HMAC_KEY_ID"] and
            app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"] is not None):
        return app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"]
    raise RuntimeError("A configured recovery-code HMAC key is required for existing MFA data.")


def recovery_code_hash(code, key_id=None):
    normalized = code.replace("-", "").replace(" ", "").upper()
    key = recovery_hmac_key_for(
        app.config["RECOVERY_CODE_HMAC_KEY_ID"] if key_id is None else key_id
    )
    return hmac.new(key, normalized.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def generate_recovery_codes():
    codes = [secrets.token_hex(5).upper() for _ in range(RECOVERY_CODE_COUNT)]
    formatted = [f"{code[:5]}-{code[5:]}" for code in codes]
    return formatted, [recovery_code_hash(code) for code in formatted]


def consume_recovery_code(code, stored_hashes, key_id=None):
    if not code:
        return None
    candidate = recovery_code_hash(code, key_id)
    remaining = list(stored_hashes)
    for index, stored_hash in enumerate(remaining):
        if hmac.compare_digest(candidate, stored_hash):
            del remaining[index]
            return remaining
    return None


def matching_totp_step(totp, code, last_accepted_step=-1, now=None):
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    current_step = int((time.time() if now is None else now) // totp.interval)
    for step in range(max(0, current_step - 1), current_step + 2):
        if step > last_accepted_step and hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def issue_mfa_enrollment_secret(expires_minutes=30):
    if isinstance(expires_minutes, bool) or not isinstance(expires_minutes, int) or not 1 <= expires_minutes <= 1440:
        raise ValueError("Enrollment expiry must be between 1 and 1440 minutes.")
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        enabled = conn.execute(
            "SELECT enabled FROM admin_mfa WHERE username=?",
            (app.config["ADMIN_USERNAME"],),
        ).fetchone()
        if enabled and enabled["enabled"]:
            raise ValueError("Admin MFA is already enabled.")
        conn.execute(
            """INSERT INTO admin_mfa_enrollment(username,secret_hash,created_at,expires_at,consumed_at)
               VALUES(?,?,?,?,NULL)
               ON CONFLICT(username) DO UPDATE SET
                 secret_hash=excluded.secret_hash,created_at=excluded.created_at,
                 expires_at=excluded.expires_at,consumed_at=NULL""",
            (
                app.config["ADMIN_USERNAME"],
                hashlib.sha256(token.encode("ascii")).hexdigest(),
                now.isoformat().replace("+00:00", "Z"),
                (now + timedelta(minutes=expires_minutes)).isoformat().replace("+00:00", "Z"),
            ),
        )
        conn.commit()
        return token
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def consume_mfa_enrollment_secret(conn, username, supplied_secret, now):
    if not supplied_secret:
        return False
    record = conn.execute(
        "SELECT secret_hash,expires_at,consumed_at FROM admin_mfa_enrollment WHERE username=?",
        (username,),
    ).fetchone()
    if not record or record["consumed_at"] is not None or record["expires_at"] <= now:
        return False
    candidate = hashlib.sha256(supplied_secret.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(candidate, record["secret_hash"]):
        return False
    updated = conn.execute(
        """UPDATE admin_mfa_enrollment SET consumed_at=?
           WHERE username=? AND secret_hash=? AND consumed_at IS NULL AND expires_at>?""",
        (now, username, candidate, now),
    )
    return updated.rowcount == 1


@app.cli.command("create-admin-enrollment-secret")
@click.option("--expires-minutes", type=click.IntRange(1, 1440), default=30, show_default=True)
def create_admin_enrollment_secret_command(expires_minutes):
    try:
        token = issue_mfa_enrollment_secret(expires_minutes)
    except ValueError:
        raise click.ClickException("Admin MFA is already enabled; no enrollment secret was issued.") from None
    click.echo("One-time admin enrollment secret (deliver out of band; do not log or share in chat):")
    click.echo(token)


def write_admin_audit(conn, action, target_type, target_id=None, before=None, after=None):
    conn.execute(
        """INSERT INTO admin_audit_log
           (admin_identity,action,target_type,target_id,created_at,ip_address,before_json,after_json)
           VALUES(?,?,?,?,?,?,?,?)""",
        (
            session.get("username", app.config["ADMIN_USERNAME"]),
            action,
            target_type,
            None if target_id is None else str(target_id),
            datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            client_ip(),
            None if before is None else json.dumps(before, sort_keys=True),
            None if after is None else json.dumps(after, sort_keys=True),
        ),
    )


def api_request():
    api_endpoints = {
        "get_menu", "place_order", "my_orders_data", "cancel_order", "reorder_items",
        "order_ratings", "submit_rating", "get_orders", "update_order_status",
        "admin_menu", "edit_menu_item", "restore_menu_item", "analytics", "update_slot_limit",
    }
    return (request.path.startswith("/api/") or request.is_json or
            request.endpoint in api_endpoints or
            request.accept_mimetypes.best == "application/json")


@app.before_request
def create_csp_nonce():
    g.csp_nonce = secrets.token_urlsafe(18)


@app.after_request
def apply_security_headers(response):
    nonce = getattr(g, "csp_nonce", "")
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "base-uri 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/admin/login") or request.path.startswith("/admin/mfa"):
        response.headers["Cache-Control"] = "no-store"
    return response


def error_response(message, status):
    if api_request():
        return jsonify({"error": message}), status
    return render_template("error.html", message=message, status=status), status


@app.errorhandler(HTTPException)
def handle_http_error(error):
    messages = {
        400: "The request could not be processed.",
        403: "You are not allowed to perform this action.",
        404: "The requested page was not found.",
        405: "The requested method is not allowed.",
        413: "The request is too large.",
    }
    return error_response(messages.get(error.code, "The request could not be completed."),
                          error.code or 500)


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return handle_http_error(error)
    app.logger.exception("Unhandled application error")
    return error_response("An internal error occurred. Please try again.", 500)


def get_db():
    conn = sqlite3.connect(app.config["DATABASE"], timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_student_profile(student_id):
    conn = get_db()
    try:
        student = conn.execute(
            "SELECT student_id,name,phone FROM students WHERE student_id=?",
            (student_id,),
        ).fetchone()
        return dict(student) if student else None
    finally:
        conn.close()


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
          name TEXT NOT NULL, phone TEXT NOT NULL, password TEXT NOT NULL,
          email TEXT, email_verified INTEGER NOT NULL DEFAULT 0,
          email_verified_at TEXT
        );
        CREATE TABLE IF NOT EXISTS student_email_verifications (
          student_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT,
          FOREIGN KEY(student_id) REFERENCES students(student_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ratings (
          id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL,
          menu_item_id INTEGER NOT NULL, student_id TEXT NOT NULL,
          rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5), comment TEXT DEFAULT '',
          created_at TEXT NOT NULL, UNIQUE(order_id, menu_item_id),
          FOREIGN KEY(order_id) REFERENCES orders(id),
          FOREIGN KEY(menu_item_id) REFERENCES menu(id)
        );
        CREATE TABLE IF NOT EXISTS order_status_history (
          id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL,
          from_status TEXT, to_status TEXT NOT NULL, actor_identity TEXT NOT NULL,
          actor_role TEXT NOT NULL, created_at TEXT NOT NULL, ip_address TEXT,
          FOREIGN KEY(order_id) REFERENCES orders(id)
        );
        CREATE TABLE IF NOT EXISTS admin_mfa (
          username TEXT PRIMARY KEY, secret_encrypted TEXT NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 0, recovery_hashes TEXT NOT NULL DEFAULT '[]',
          recovery_hash_key_id TEXT NOT NULL DEFAULT 'legacy-v1',
          last_totp_step INTEGER NOT NULL DEFAULT -1
        );
        CREATE TABLE IF NOT EXISTS admin_mfa_enrollment (
          username TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
          created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS mfa_key_registry (
          purpose TEXT NOT NULL, key_id TEXT NOT NULL, key_fingerprint TEXT NOT NULL,
          PRIMARY KEY(purpose,key_id)
        );
        CREATE TABLE IF NOT EXISTS admin_audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT, admin_identity TEXT NOT NULL,
          action TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT,
          created_at TEXT NOT NULL, ip_address TEXT, before_json TEXT, after_json TEXT
        );
    """)
    conn.execute("BEGIN IMMEDIATE")
    # Idempotent schema migrations preserve the existing database and order history.
    migrations = {
        "orders": {"location": "TEXT DEFAULT ''", "pickup_date": "TEXT"},
        "order_items": {"item_name": "TEXT"},
        "students": {
            "email": "TEXT",
            "email_verified": "INTEGER NOT NULL DEFAULT 0",
            "email_verified_at": "TEXT",
        },
        "admin_mfa": {
            "recovery_hash_key_id": "TEXT NOT NULL DEFAULT 'legacy-v1'",
            "last_totp_step": "INTEGER NOT NULL DEFAULT -1",
        },
    }
    for table, cols in migrations.items():
        existing = {row[1] for row in cur.execute(f"PRAGMA table_info({table})")}
        for name, definition in cols.items():
            if name not in existing:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    seen_emails = set()
    try:
        for row in cur.execute(
            "SELECT id,email FROM students WHERE email IS NOT NULL AND email!=''"
        ).fetchall():
            normalized_email = normalize_student_email(row["email"])
            if not normalized_email or normalized_email in seen_emails:
                raise ValueError("Student email values are invalid or duplicated.")
            seen_emails.add(normalized_email)
            if normalized_email != row["email"]:
                cur.execute(
                    "UPDATE students SET email=? WHERE id=?",
                    (normalized_email, row["id"]),
                )
    except ValueError:
        conn.rollback()
        conn.close()
        raise RuntimeError(
            "Existing student emails require manual normalization before migration."
        ) from None
    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS uq_students_normalized_email
           ON students(email) WHERE email IS NOT NULL AND email!=''"""
    )
    # Convert legacy local-time order timestamps to explicit UTC once. The old
    # application wrote naive local timestamps on an India-based campus.
    cur.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('timestamps_utc_migrated','0')")
    if cur.execute("SELECT value FROM settings WHERE key='timestamps_utc_migrated'").fetchone()[0] != "1":
        for row in cur.execute("SELECT id,order_time FROM orders").fetchall():
            try:
                old_time = datetime.fromisoformat(row["order_time"])
            except (TypeError, ValueError):
                continue
            if old_time.tzinfo is None:
                old_time = old_time.replace(tzinfo=INDIA)
                cur.execute("UPDATE orders SET order_time=? WHERE id=?",
                            (old_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), row["id"]))
        cur.execute("UPDATE settings SET value='1' WHERE key='timestamps_utc_migrated'")
    cur.execute("""UPDATE orders SET pickup_date=substr(datetime(order_time,'+5 hours','+30 minutes'),1,10)
        WHERE pickup_date IS NULL AND order_time IS NOT NULL""")
    # Preserve the item label when a menu item is later retired.
    cur.execute("UPDATE order_items SET item_name=(SELECT name FROM menu WHERE menu.id=order_items.menu_item_id) WHERE item_name IS NULL")
    # Keep legacy pickup records and migrate their current state without deleting orders.
    legacy_pickups = cur.execute("SELECT id FROM orders WHERE status='picked_up'").fetchall()
    for row in legacy_pickups:
        cur.execute(
            """INSERT INTO order_status_history
               (order_id,from_status,to_status,actor_identity,actor_role,created_at,ip_address)
               VALUES(?,?,'collected','system:migration','system',?,NULL)""",
            (row["id"], "picked_up", datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")),
        )
    cur.execute("UPDATE orders SET status='collected' WHERE status='picked_up'")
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
    try:
        for row in cur.execute(
            "SELECT secret_encrypted FROM admin_mfa WHERE secret_encrypted IS NOT NULL"
        ).fetchall():
            decrypt_totp_secret(row["secret_encrypted"])
    except (InvalidToken, UnicodeDecodeError, UnicodeEncodeError, ValueError, TypeError):
        conn.rollback()
        conn.close()
        raise RuntimeError(
            "TOTP_ENCRYPTION_KEY cannot decrypt an existing admin MFA secret."
        ) from None
    key_materials = {
        ("totp-encryption", "v1"): app.config["TOTP_ENCRYPTION_KEY"],
        ("recovery-hmac", app.config["RECOVERY_CODE_HMAC_KEY_ID"]): app.config["RECOVERY_CODE_HMAC_KEY"],
    }
    if app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"] is not None:
        key_materials[(
            "recovery-hmac", app.config["LEGACY_RECOVERY_CODE_HMAC_KEY_ID"]
        )] = app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"]
    required_recovery_ids = {
        row[0] for row in cur.execute(
            "SELECT DISTINCT recovery_hash_key_id FROM admin_mfa WHERE recovery_hashes!='[]'"
        )
    }
    configured_recovery_ids = {
        key_id for purpose, key_id in key_materials if purpose == "recovery-hmac"
    }
    if not required_recovery_ids.issubset(configured_recovery_ids):
        conn.rollback()
        conn.close()
        raise RuntimeError(
            "Existing recovery codes require their configured current or legacy HMAC key."
        )
    try:
        for (purpose, key_id), material in key_materials.items():
            fingerprint = hashlib.sha256(material).hexdigest()
            registered = cur.execute(
                "SELECT key_fingerprint FROM mfa_key_registry WHERE purpose=? AND key_id=?",
                (purpose, key_id),
            ).fetchone()
            if registered and not hmac.compare_digest(registered[0], fingerprint):
                raise RuntimeError(
                    f"The configured {purpose} key does not match its registered key ID."
                )
            cur.execute(
                """INSERT OR IGNORE INTO mfa_key_registry(purpose,key_id,key_fingerprint)
                   VALUES(?,?,?)""",
                (purpose, key_id, fingerprint),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    conn.close()


def form_error(message, status=400):
    return jsonify({"error": message}), status


def india_today():
    return datetime.now(INDIA).date()


def available_pickup_slots():
    now = datetime.now(INDIA)
    return [slot for slot in PICKUP_SLOTS
            if datetime.combine(now.date(), datetime.strptime(slot, "%I:%M %p").time(), tzinfo=INDIA) > now]


@app.context_processor
def csrf_context():
    from flask_wtf.csrf import generate_csrf
    return {"csrf_token": generate_csrf, "csp_nonce": getattr(g, "csp_nonce", "")}


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    if session.get("role") == "student":
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        if not login_rate_limiter.allow("student", client_ip(), 5):
            return render_template("student_login.html", error="Too many sign-in attempts. Try again later."), 429
        email = normalize_student_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        conn = get_db()
        student = conn.execute(
            """SELECT student_id,password FROM students
               WHERE email=? AND email_verified=1""",
            (email or "",),
        ).fetchone()
        try:
            password_valid = check_password_hash(
                student["password"] if student else DUMMY_PASSWORD_HASH,
                password,
            )
        except (ValueError, TypeError):
            password_valid = False
        conn.close()
        if student and password_valid:
            login_rate_limiter.clear("student", client_ip())
            refresh_session(role="student", student_id=student["student_id"])
            return redirect(url_for("index"))
        error = "Invalid email or password."
    return render_template("student_login.html", error=error)


@app.route("/student/register", methods=["GET", "POST"])
def student_register():
    if session.get("role") == "student":
        return redirect(url_for("index"))
    error = success = None
    if request.method == "POST":
        name, sid = request.form.get("name", "").strip(), request.form.get("student_id", "").strip()
        phone, password = request.form.get("phone", "").strip(), request.form.get("password", "")
        email = normalize_student_email(request.form.get("email", ""))
        if not login_rate_limiter.allow("student-register", client_ip(), 5):
            error = "Too many registration attempts. Try again later."
        elif not all((name, sid, phone, password, request.form.get("confirm_password", ""))):
            error = "All fields are required."
        elif not email:
            error = "Enter a valid email address."
        elif password != request.form.get("confirm_password"):
            error = "Passwords do not match."
        else:
            conn = get_db()
            token = None
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """INSERT INTO students
                       (student_id,name,phone,password,email,email_verified)
                       VALUES (?,?,?,?,?,0)""",
                    (sid, name, phone, generate_password_hash(password), email),
                )
                token = create_student_verification_token(conn, sid)
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
            finally:
                conn.close()
            if token:
                try:
                    deliver_student_verification_email(email, token)
                except Exception:
                    app.logger.exception("Student verification email delivery failed.")
            success = (
                "If the details are eligible, verification instructions will be sent "
                "to that email address."
            )
    return render_template("student_register.html", error=error, success=success), (
        429 if error and error.startswith("Too many") else 202 if success else 200
    )


@app.route("/student/claim-email", methods=["GET", "POST"])
def claim_student_email():
    if session.get("role") == "student":
        return redirect(url_for("index"))
    if request.method == "GET":
        return render_template("student_claim_email.html", error=None, success=None)
    if not login_rate_limiter.allow("student-email-claim", client_ip(), 5):
        return render_template(
            "student_claim_email.html",
            error="Too many attempts. Try again later.",
            success=None,
        ), 429

    student_id = request.form.get("student_id", "").strip()
    password = request.form.get("password", "")
    email = normalize_student_email(request.form.get("email", ""))
    token = None
    if student_id and password and email:
        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            student = conn.execute(
                "SELECT password,email_verified FROM students WHERE student_id=?",
                (student_id,),
            ).fetchone()
            password_valid = False
            if student:
                try:
                    password_valid = check_password_hash(student["password"], password)
                except (ValueError, TypeError):
                    password_valid = False
            if password_valid and not student["email_verified"]:
                conn.execute(
                    """UPDATE students SET email=?,email_verified=0,email_verified_at=NULL
                       WHERE student_id=?""",
                    (email, student_id),
                )
                token = create_student_verification_token(conn, student_id)
                conn.commit()
            else:
                conn.rollback()
        except sqlite3.IntegrityError:
            conn.rollback()
        finally:
            conn.close()
    if token:
        try:
            deliver_student_verification_email(email, token)
        except Exception:
            app.logger.exception("Student verification email delivery failed.")
    return render_template(
        "student_claim_email.html",
        error=None,
        success=(
            "If the account is eligible, verification instructions will be sent "
            "to that email address."
        ),
    ), 202


@app.route("/student/resend-verification", methods=["POST"])
def resend_student_verification():
    if not login_rate_limiter.allow("student-resend-ip", client_ip(), 3):
        return render_template(
            "student_login.html", error="Too many requests. Try again later."
        ), 429
    email = normalize_student_email(request.form.get("email", ""))
    rate_key = hashlib.sha256((email or "invalid").encode("utf-8")).hexdigest()
    allowed_for_email = login_rate_limiter.allow("student-resend-email", rate_key, 3)
    token = None
    if email and allowed_for_email:
        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            student = conn.execute(
                """SELECT student_id FROM students
                   WHERE email=? AND email_verified=0""",
                (email,),
            ).fetchone()
            if student:
                token = create_student_verification_token(conn, student["student_id"])
                conn.commit()
            else:
                conn.rollback()
        finally:
            conn.close()
    if token:
        try:
            deliver_student_verification_email(email, token)
        except Exception:
            app.logger.exception("Student verification email delivery failed.")
    return render_template(
        "student_login.html",
        error=None,
        notice="If the address is eligible, verification instructions will be sent.",
    ), 202


@app.route("/student/verify-email", methods=["GET", "POST"])
def verify_student_email():
    if request.method == "GET":
        return render_template("student_verify_email.html", error=None, success=None)
    if not login_rate_limiter.allow("student-email-verify", client_ip(), 10):
        return render_template(
            "student_verify_email.html",
            error="Too many attempts. Try again later.",
            success=None,
        ), 429
    token = request.form.get("token", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,60}", token):
        return render_template(
            "student_verify_email.html",
            error="This verification link is invalid or expired.",
            success=None,
        ), 400

    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        verification = conn.execute(
            """SELECT student_id FROM student_email_verifications
               WHERE token_hash=? AND consumed_at IS NULL AND expires_at>?""",
            (token_hash, now),
        ).fetchone()
        if not verification:
            conn.rollback()
            return render_template(
                "student_verify_email.html",
                error="This verification link is invalid or expired.",
                success=None,
            ), 400
        consumed = conn.execute(
            """UPDATE student_email_verifications SET consumed_at=?
               WHERE student_id=? AND token_hash=? AND consumed_at IS NULL AND expires_at>?""",
            (now, verification["student_id"], token_hash, now),
        )
        verified = conn.execute(
            """UPDATE students SET email_verified=1,email_verified_at=?
               WHERE student_id=? AND email IS NOT NULL AND email_verified=0""",
            (now, verification["student_id"]),
        )
        if consumed.rowcount != 1 or verified.rowcount != 1:
            conn.rollback()
            return render_template(
                "student_verify_email.html",
                error="This verification link is invalid or expired.",
                success=None,
            ), 400
        conn.commit()
    finally:
        conn.close()
    return render_template(
        "student_verify_email.html",
        error=None,
        success="Your email is verified. You can now sign in.",
    )


@app.route("/student/logout", methods=["POST"])
def student_logout():
    session.clear()
    return redirect(url_for("student_login"))


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("role") == "admin" and session.get("admin_mfa_verified") is True:
        return redirect(url_for("admin"))
    if session.get("admin_mfa_pending_username"):
        return redirect(url_for("admin_mfa_verify"))
    error = None
    if request.method == "POST":
        if not login_rate_limiter.allow("admin", client_ip(), 3):
            return render_template("admin_login.html", error="Too many sign-in attempts. Try again later."), 429
        valid_username = constant_time_equal(request.form.get("username", ""), app.config["ADMIN_USERNAME"])
        valid_password = constant_time_equal(request.form.get("password", ""), app.config["ADMIN_PASSWORD"])
        if valid_username and valid_password:
            username = app.config["ADMIN_USERNAME"]
            conn = get_db()
            needs_mfa = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                record = conn.execute("SELECT * FROM admin_mfa WHERE username=?", (username,)).fetchone()
                if record and record["enabled"]:
                    conn.commit()
                    needs_mfa = True
                else:
                    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    enrollment_secret = request.form.get("enrollment_secret", "")
                    if consume_mfa_enrollment_secret(conn, username, enrollment_secret, now):
                        secret_value = pyotp.random_base32()
                        conn.execute(
                            """INSERT INTO admin_mfa
                               (username,secret_encrypted,enabled,recovery_hashes,recovery_hash_key_id,last_totp_step)
                               VALUES(?,?,0,'[]',?,-1)
                               ON CONFLICT(username) DO UPDATE SET
                                 secret_encrypted=excluded.secret_encrypted,enabled=0,recovery_hashes='[]',
                                 recovery_hash_key_id=excluded.recovery_hash_key_id,last_totp_step=-1""",
                            (username, encrypt_totp_secret(secret_value), app.config["RECOVERY_CODE_HMAC_KEY_ID"]),
                        )
                        write_admin_audit(
                            conn, "mfa.enrollment_started", "admin", username,
                            after={"mfa_enabled": False},
                        )
                        conn.commit()
                        needs_mfa = True
                    else:
                        conn.rollback()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                conn.close()
                raise
            conn.close()
            if needs_mfa:
                refresh_session(
                    permanent=False,
                    admin_mfa_pending_username=username,
                    admin_mfa_pending_at=time.time(),
                )
                return redirect(url_for("admin_mfa_verify"))
        error = "Invalid username or password."
    return render_template("admin_login.html", error=error)


@app.route("/admin/mfa/verify", methods=["GET", "POST"])
def admin_mfa_verify():
    username = session.get("admin_mfa_pending_username")
    pending_at = session.get("admin_mfa_pending_at")
    if (username != app.config["ADMIN_USERNAME"] or not isinstance(pending_at, (int, float)) or
            time.time() - pending_at > ADMIN_MFA_PENDING_SECONDS):
        session.clear()
        return redirect(url_for("admin_login"))

    if request.method == "POST" and not login_rate_limiter.allow("admin", client_ip(), 3):
        return render_template(
            "admin_mfa_verify.html", enrollment=False, secret=None,
            provisioning_uri=None, error="Too many sign-in attempts. Try again later.",
        ), 429

    conn = get_db()
    recovery_codes = None
    try:
        if request.method == "POST":
            conn.execute("BEGIN IMMEDIATE")
        record = conn.execute("SELECT * FROM admin_mfa WHERE username=?", (username,)).fetchone()
        if not record:
            session.clear()
            return redirect(url_for("admin_login"))

        if request.method == "GET":
            secret_value = None if record["enabled"] else decrypt_totp_secret(record["secret_encrypted"])
            return render_template(
                "admin_mfa_verify.html",
                enrollment=not bool(record["enabled"]),
                secret=secret_value,
                provisioning_uri=(pyotp.TOTP(secret_value).provisioning_uri(
                    name=username, issuer_name="Campus Eats") if secret_value else None),
                error=None,
            )

        code = request.form.get("code", "").strip()
        recovery_code = request.form.get("recovery_code", "").strip()
        secret_value = decrypt_totp_secret(record["secret_encrypted"])
        totp = pyotp.TOTP(secret_value)
        if not record["enabled"]:
            accepted_step = matching_totp_step(totp, code, record["last_totp_step"])
            if accepted_step is None:
                return render_template(
                    "admin_mfa_verify.html", enrollment=True, secret=secret_value,
                    provisioning_uri=totp.provisioning_uri(
                        name=username, issuer_name="Campus Eats"),
                    error="Invalid authentication code.",
                ), 401
            recovery_codes, hashes = generate_recovery_codes()
            conn.execute(
                """UPDATE admin_mfa SET enabled=1,recovery_hashes=?,recovery_hash_key_id=?,
                   last_totp_step=? WHERE username=?""",
                (json.dumps(hashes), app.config["RECOVERY_CODE_HMAC_KEY_ID"], accepted_step, username),
            )
            write_admin_audit(
                conn, "mfa.enrolled", "admin", username,
                before={"mfa_enabled": False}, after={"mfa_enabled": True},
            )
            conn.commit()
            login_rate_limiter.clear("admin", client_ip())
            refresh_session(role="admin", username=username, admin_mfa_verified=True)
            return render_template("admin_mfa_recovery.html", recovery_codes=recovery_codes)

        accepted_step = matching_totp_step(totp, code, record["last_totp_step"])
        valid = accepted_step is not None
        remaining_hashes = None
        if valid:
            updated = conn.execute(
                """UPDATE admin_mfa SET last_totp_step=?
                   WHERE username=? AND last_totp_step<?""",
                (accepted_step, username, accepted_step),
            )
            valid = updated.rowcount == 1
        if not valid and recovery_code:
            remaining_hashes = consume_recovery_code(
                recovery_code,
                json.loads(record["recovery_hashes"]),
                record["recovery_hash_key_id"],
            )
            valid = remaining_hashes is not None
        if not valid:
            return render_template(
                "admin_mfa_verify.html", enrollment=False, secret=None, provisioning_uri=None,
                error="Invalid authentication code.",
            ), 401

        if remaining_hashes is not None:
            conn.execute("UPDATE admin_mfa SET recovery_hashes=? WHERE username=?",
                         (json.dumps(remaining_hashes), username))
            write_admin_audit(
                conn, "mfa.recovery_code_used", "admin", username,
                before={"remaining_recovery_codes": len(json.loads(record["recovery_hashes"]))},
                after={"remaining_recovery_codes": len(remaining_hashes)},
            )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    login_rate_limiter.clear("admin", client_ip())
    refresh_session(role="admin", username=username, admin_mfa_verified=True)
    return redirect(url_for("admin"))


@app.route("/admin/mfa/recovery-codes", methods=["POST"])
@login_required_admin
def regenerate_admin_recovery_codes():
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        record = conn.execute(
            "SELECT enabled,recovery_hashes FROM admin_mfa WHERE username=?",
            (app.config["ADMIN_USERNAME"],),
        ).fetchone()
        if not record or not record["enabled"]:
            conn.rollback()
            return form_error("Admin MFA is not enabled.", 409)
        recovery_codes, hashes = generate_recovery_codes()
        previous_count = len(json.loads(record["recovery_hashes"]))
        conn.execute(
            """UPDATE admin_mfa SET recovery_hashes=?,recovery_hash_key_id=?
               WHERE username=?""",
            (json.dumps(hashes), app.config["RECOVERY_CODE_HMAC_KEY_ID"], app.config["ADMIN_USERNAME"]),
        )
        write_admin_audit(
            conn, "mfa.recovery_codes_regenerated", "admin", app.config["ADMIN_USERNAME"],
            before={"remaining_recovery_codes": previous_count},
            after={"remaining_recovery_codes": len(hashes)},
        )
        conn.commit()
        return render_template("admin_mfa_recovery.html", recovery_codes=recovery_codes)
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/")
@login_required_student
def index():
    slots = available_pickup_slots()
    conn = get_db()
    student = conn.execute(
        "SELECT student_id,name,phone FROM students WHERE student_id=?",
        (session["student_id"],),
    ).fetchone()
    if not student:
        conn.close()
        session.clear()
        return redirect(url_for("student_login"))
    limit_row = conn.execute("SELECT value FROM settings WHERE key='slot_limit'").fetchone()
    slot_limit = int(limit_row[0]) if limit_row else 20
    counts = {row["pickup_time"]: row["n"] for row in conn.execute(
        "SELECT pickup_time,COUNT(*) n FROM orders WHERE pickup_date=? AND status NOT IN ('cancelled','rejected') GROUP BY pickup_time",
        (india_today().isoformat(),))}
    conn.close()
    slot_options = [{"time": slot, "full": counts.get(slot, 0) >= slot_limit}
                    for slot in PICKUP_SLOTS if slot in slots]
    slot_options = [{**slot, "remaining": max(0, slot_limit - counts.get(slot["time"], 0))}
                    for slot in slot_options]
    return render_template("index.html", student_name=student["name"],
                           student_id=student["student_id"], phone=student["phone"],
                           pickup_slots=slot_options,
                           no_pickup_slots=not any(not slot["full"] for slot in slot_options))


@app.route("/admin")
@login_required_admin
def admin():
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key='slot_limit'").fetchone()
    conn.close()
    return render_template("admin.html", pickup_slots=PICKUP_SLOTS, slot_limit=int(row[0]) if row else 20)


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
            item_id, quantity = item.get("id"), item.get("quantity")
            if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id <= 0:
                return form_error("Menu item IDs must be positive integers.")
            if isinstance(quantity, bool) or not isinstance(quantity, int) or not 1 <= quantity <= 20:
                return form_error("Each quantity must be an integer from 1 to 20.")
            if item_id not in normalized and len(normalized) >= 10:
                return form_error("An order may contain no more than 10 distinct menu items.")
            normalized[item_id] = normalized.get(item_id, 0) + quantity
            if normalized[item_id] > 20:
                return form_error("Each item quantity must be 20 or less.")
    except (ValueError, TypeError):
        return form_error("Menu item IDs and quantities must be valid integers.")
    pickup = data.get("pickup_time")
    if pickup not in PICKUP_SLOTS:
        return form_error("Choose a valid pickup time.")
    slot_day = india_today()
    if pickup not in available_pickup_slots():
        return form_error("That pickup time has passed. Choose a future slot today.")
    location = str(data.get("location", "")).strip()
    if not location or len(location) > 200:
        return form_error("A valid pickup location is required.")

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        student = conn.execute(
            "SELECT student_id,name,phone FROM students WHERE student_id=?",
            (session["student_id"],),
        ).fetchone()
        if not student:
            conn.rollback()
            session.clear()
            return form_error("Please sign in again.", 401)
        placeholders = ",".join("?" for _ in normalized)
        rows = conn.execute(f"SELECT * FROM menu WHERE available=1 AND id IN ({placeholders})", tuple(normalized)).fetchall()
        menu = {row["id"]: row for row in rows}
        if len(menu) != len(normalized):
            conn.rollback()
            return form_error("One or more menu items are unavailable.")
        count = conn.execute("SELECT COUNT(*) FROM orders WHERE pickup_date=? AND pickup_time=? AND status NOT IN ('cancelled','rejected')",
                             (slot_day.isoformat(), pickup)).fetchone()[0]
        limit = conn.execute("SELECT value FROM settings WHERE key='slot_limit'").fetchone()
        slot_limit = int(limit[0]) if limit else 20
        if count >= slot_limit:
            conn.rollback()
            return form_error("That pickup slot is full. Please choose another.", 409)
        total = sum(menu[i]["price"] * quantity for i, quantity in normalized.items())
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        cur = conn.execute("INSERT INTO orders (student_name,student_id,phone,order_time,pickup_time,total_amount,location,pickup_date) VALUES (?,?,?,?,?,?,?,?)",
                           (student["name"], student["student_id"], student["phone"], now,
                            pickup, total, location, slot_day.isoformat()))
        order_id = cur.lastrowid
        for item_id, quantity in normalized.items():
            conn.execute("INSERT INTO order_items (order_id,menu_item_id,quantity,price,item_name) VALUES (?,?,?,?,?)",
                         (order_id, item_id, quantity, menu[item_id]["price"], menu[item_id]["name"]))
        conn.execute(
            """INSERT INTO order_status_history
               (order_id,from_status,to_status,actor_identity,actor_role,created_at,ip_address)
               VALUES(?,NULL,'pending',?,'student',?,?)""",
            (order_id, session["student_id"], now, client_ip()),
        )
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
    student = get_student_profile(session["student_id"])
    if not student:
        session.clear()
        return redirect(url_for("student_login"))
    return render_template("my_orders.html", student_name=student["name"], student_id=student["student_id"])


@app.route("/my-orders/data")
@login_required_student
def my_orders_data():
    conn = get_db()
    rows = conn.execute("""SELECT o.*, GROUP_CONCAT(COALESCE(oi.item_name,m.name) || ' x' || oi.quantity, ', ') items
      FROM orders o LEFT JOIN order_items oi ON o.id=oi.order_id
      LEFT JOIN menu m ON oi.menu_item_id=m.id WHERE o.student_id=?
      GROUP BY o.id ORDER BY o.created_at DESC""", (session["student_id"],)).fetchall()
    conn.close()
    orders = [dict(row) for row in rows]
    for order in orders:
        if order.get("created_at") and not order["created_at"].endswith("Z"):
            order["created_at"] = order["created_at"].replace(" ", "T", 1) + "Z"
    return jsonify(orders)


@app.route("/my-orders/<int:order_id>/cancel", methods=["POST"])
@login_required_student
def cancel_order(order_id):
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        order = conn.execute(
            "SELECT status FROM orders WHERE id=? AND student_id=?",
            (order_id, session["student_id"]),
        ).fetchone()
        if not order or order["status"] != "pending":
            conn.rollback()
            return form_error("Order not found or it can no longer be cancelled.", 409)
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        conn.execute("UPDATE orders SET status='cancelled' WHERE id=? AND status='pending'", (order_id,))
        conn.execute(
            """INSERT INTO order_status_history
               (order_id,from_status,to_status,actor_identity,actor_role,created_at,ip_address)
               VALUES(?,?,'cancelled',?,'student',?,?)""",
            (order_id, order["status"], session["student_id"], now, client_ip()),
        )
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        raise
    finally:
        conn.close()
    return jsonify(success=True)


@app.route("/my-orders/<int:order_id>/reorder")
@login_required_student
def reorder_items(order_id):
    conn = get_db()
    order = conn.execute("SELECT id FROM orders WHERE id=? AND student_id=?", (order_id, session["student_id"])).fetchone()
    if not order:
        conn.close()
        return form_error("Order not found.", 404)
    rows = conn.execute("""SELECT oi.menu_item_id id,oi.quantity,m.name,m.price,m.available
      FROM order_items oi LEFT JOIN menu m ON m.id=oi.menu_item_id WHERE oi.order_id=?""", (order_id,)).fetchall()
    conn.close()
    available = [{"id": r["id"], "quantity": r["quantity"], "name": r["name"], "price": r["price"]}
                 for r in rows if r["available"]]
    skipped = [r["name"] or "Previously ordered item" for r in rows if not r["available"]]
    return jsonify(items=available, skipped=skipped)


@app.route("/my-orders/<int:order_id>/ratings")
@login_required_student
def order_ratings(order_id):
    conn = get_db()
    order = conn.execute("SELECT id,status FROM orders WHERE id=? AND student_id=?", (order_id, session["student_id"])).fetchone()
    if not order:
        conn.close()
        return form_error("Order not found.", 404)
    rows = conn.execute("""SELECT oi.menu_item_id id,COALESCE(oi.item_name,m.name) name,r.rating,r.comment
      FROM order_items oi LEFT JOIN menu m ON m.id=oi.menu_item_id
      LEFT JOIN ratings r ON r.order_id=oi.order_id AND r.menu_item_id=oi.menu_item_id
      WHERE oi.order_id=?""", (order_id,)).fetchall()
    conn.close()
    return jsonify(status=order["status"], items=[dict(row) for row in rows])


@app.route("/my-orders/<int:order_id>/ratings", methods=["POST"])
@login_required_student
def submit_rating(order_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return form_error("A JSON object is required.")
    item_id, rating = data.get("menu_item_id"), data.get("rating")
    comment = str(data.get("comment", "")).strip()
    if isinstance(item_id, bool) or not isinstance(item_id, int) or isinstance(rating, bool) or not isinstance(rating, int) or not 1 <= rating <= 5 or len(comment) > 500:
        return form_error("Choose a rating from 1 to 5 and keep comments under 500 characters.")
    conn = get_db()
    eligible = conn.execute("""SELECT 1 FROM orders o JOIN order_items oi ON oi.order_id=o.id
      WHERE o.id=? AND o.student_id=? AND o.status='collected' AND oi.menu_item_id=?""",
      (order_id, session["student_id"], item_id)).fetchone()
    if not eligible:
        conn.close()
        return form_error("Ratings are available only for items in your collected orders.", 403)
    try:
        conn.execute("INSERT INTO ratings(order_id,menu_item_id,student_id,rating,comment,created_at) VALUES(?,?,?,?,?,?)",
                     (order_id, item_id, session["student_id"], rating, comment,
                      datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return form_error("You already rated this item.", 409)
    conn.close()
    return jsonify(success=True)


@app.route("/admin/orders")
@login_required_admin
def get_orders():
    conn = get_db()
    rows = conn.execute("""SELECT o.*, GROUP_CONCAT(COALESCE(oi.item_name,m.name) || ' x' || oi.quantity, ', ') items
      FROM orders o LEFT JOIN order_items oi ON o.id=oi.order_id
      LEFT JOIN menu m ON oi.menu_item_id=m.id GROUP BY o.id ORDER BY o.created_at DESC""").fetchall()
    conn.close()
    orders = [dict(row) for row in rows]
    for order in orders:
        if order.get("created_at") and not order["created_at"].endswith("Z"):
            order["created_at"] = order["created_at"].replace(" ", "T", 1) + "Z"
    return jsonify(orders)


@app.route("/admin/orders/<int:order_id>/status", methods=["PUT"])
@login_required_admin
def update_order_status(order_id):
    data = request.get_json(silent=True)
    status = data.get("status") if isinstance(data, dict) else None
    if not isinstance(status, str) or status not in STATUSES:
        return form_error("Choose a valid order status.")
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        order = conn.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order:
            conn.rollback()
            return form_error("Order not found.", 404)
        before_status = order["status"]
        if status not in ORDER_TRANSITIONS.get(before_status, set()):
            conn.rollback()
            return form_error("That order status transition is not allowed.", 409)
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        cur = conn.execute(
            "UPDATE orders SET status=? WHERE id=? AND status=?",
            (status, order_id, before_status),
        )
        if cur.rowcount != 1:
            conn.rollback()
            return form_error("The order changed before this update. Refresh and try again.", 409)
        conn.execute(
            """INSERT INTO order_status_history
               (order_id,from_status,to_status,actor_identity,actor_role,created_at,ip_address)
               VALUES(?,?,?,?,'admin',?,?)""",
            (order_id, before_status, status, session["username"], now, client_ip()),
        )
        write_admin_audit(
            conn, "order.status_changed", "order", order_id,
            before={"status": before_status}, after={"status": status},
        )
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        raise
    finally:
        conn.close()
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
    if (not name or len(name) > 100 or category not in CATEGORIES or not 0 < price <= 100000 or
            (image_url and (not (image_url.startswith("/static/") or image_url.startswith("https://")) or
                            any(char in image_url for char in "\"'<> \r\n")))):
        conn.close()
        return form_error("Name, a positive price, and a valid category are required.")
    cur = conn.execute("INSERT INTO menu (name,description,price,category,image_url) VALUES (?,?,?,?,?)",
                       (name, description[:500], price, category, image_url[:500]))
    item_id = cur.lastrowid
    write_admin_audit(
        conn, "menu.created", "menu_item", item_id, after={
            "name": name, "description": description[:500], "price": price,
            "category": category, "image_url": image_url[:500], "available": True,
        },
    )
    conn.commit()
    conn.close()
    return jsonify(success=True, id=item_id), 201


@app.route("/admin/menu/<int:item_id>", methods=["PUT", "DELETE"])
@login_required_admin
def edit_menu_item(item_id):
    conn = get_db()
    conn.execute("BEGIN IMMEDIATE")
    previous = conn.execute("SELECT * FROM menu WHERE id=?", (item_id,)).fetchone()
    if not previous:
        conn.rollback()
        conn.close()
        return form_error("Menu item not found.", 404)
    before = dict(previous)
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
        if (not name or len(name) > 100 or category not in CATEGORIES or not 0 < price <= 100000 or
                (image_url and (not (image_url.startswith("/static/") or image_url.startswith("https://")) or
                                any(char in image_url for char in "\"'<> \r\n")))):
            conn.close()
            return form_error("Name, a positive price, and a valid category are required.")
        cur = conn.execute("UPDATE menu SET name=?,description=?,price=?,category=?,image_url=? WHERE id=?",
                           (name, description[:500], price, category, image_url[:500], item_id))
    if cur.rowcount != 1:
        conn.rollback()
        conn.close()
        return form_error("Menu item not found.", 404)
    updated = conn.execute("SELECT * FROM menu WHERE id=?", (item_id,)).fetchone()
    write_admin_audit(
        conn, "menu.updated" if request.method == "PUT" else "menu.retired",
        "menu_item", item_id, before=before, after=dict(updated),
    )
    conn.commit()
    conn.close()
    return jsonify(success=True)


@app.route("/admin/menu/<int:item_id>/restore", methods=["POST"])
@login_required_admin
def restore_menu_item(item_id):
    conn = get_db()
    conn.execute("BEGIN IMMEDIATE")
    previous = conn.execute("SELECT * FROM menu WHERE id=?", (item_id,)).fetchone()
    if not previous:
        conn.rollback()
        conn.close()
        return form_error("Menu item not found.", 404)
    cur = conn.execute("UPDATE menu SET available=1 WHERE id=?", (item_id,))
    if cur.rowcount != 1:
        conn.rollback()
        conn.close()
        return form_error("Menu item not found.", 404)
    updated = conn.execute("SELECT * FROM menu WHERE id=?", (item_id,)).fetchone()
    write_admin_audit(conn, "menu.restored", "menu_item", item_id,
                      before=dict(previous), after=dict(updated))
    conn.commit()
    conn.close()
    return jsonify(success=True)


@app.route("/admin/analytics")
@login_required_admin
def analytics():
    days = request.args.get("days", "7")
    if days not in {"7", "30"}:
        return form_error("Days must be 7 or 30.")
    conn = get_db()
    start = (india_today() - timedelta(days=int(days) - 1)).isoformat()
    daily = conn.execute("SELECT substr(datetime(order_time,'+5 hours','+30 minutes'),1,10) day, SUM(total_amount) revenue FROM orders WHERE status='collected' AND substr(datetime(order_time,'+5 hours','+30 minutes'),1,10)>=? GROUP BY day ORDER BY day", (start,)).fetchall()
    best = conn.execute("""SELECT COALESCE(oi.item_name,m.name) name,SUM(oi.quantity) quantity FROM order_items oi
      JOIN orders o ON o.id=oi.order_id LEFT JOIN menu m ON m.id=oi.menu_item_id
      WHERE o.status='collected' AND substr(datetime(o.order_time,'+5 hours','+30 minutes'),1,10)>=? GROUP BY oi.menu_item_id, name ORDER BY quantity DESC LIMIT 10""", (start,)).fetchall()
    slots = conn.execute("SELECT pickup_time,COUNT(*) count FROM orders WHERE status='collected' AND pickup_date>=? GROUP BY pickup_time ORDER BY count DESC LIMIT 10", (start,)).fetchall()
    ratings = conn.execute("SELECT m.name,ROUND(AVG(r.rating),2) average,COUNT(*) count FROM ratings r JOIN menu m ON m.id=r.menu_item_id GROUP BY r.menu_item_id ORDER BY average DESC").fetchall()
    conn.close()
    return jsonify(days=int(days), daily=[dict(r) for r in daily], best_sellers=[dict(r) for r in best],
                   busiest_slots=[dict(r) for r in slots], ratings=[dict(r) for r in ratings])


@app.route("/admin/slot-limit", methods=["PUT"])
@login_required_admin
def update_slot_limit():
    data = request.get_json(silent=True)
    value = data.get("limit") if isinstance(data, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 500:
        return form_error("Slot limit must be an integer from 1 to 500.")
    conn = get_db()
    previous = conn.execute("SELECT value FROM settings WHERE key='slot_limit'").fetchone()
    before = int(previous[0]) if previous else 20
    conn.execute("INSERT INTO settings(key,value) VALUES('slot_limit',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(value),))
    write_admin_audit(
        conn, "settings.slot_limit_changed", "setting", "slot_limit",
        before={"limit": before}, after={"limit": value},
    )
    conn.commit()
    conn.close()
    return jsonify(success=True, limit=value)


# Initialize tables on import so WSGI servers and the development server share startup behavior.
init_db()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0").lower() in {"1", "true", "yes"}
    app.run(debug=debug, host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
