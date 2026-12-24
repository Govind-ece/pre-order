"""Create the portable Campus Eats schema and migrate legacy SQLite data."""

from datetime import datetime, timedelta, timezone

from alembic import op
from email_validator import EmailNotValidError, validate_email
import sqlalchemy as sa
from sqlalchemy import inspect, text
from werkzeug.security import generate_password_hash

from models import capacity_guard, metadata


revision = "0001_sqlalchemy_schema"
down_revision = None
branch_labels = None
depends_on = None

INDIA = timezone(timedelta(hours=5, minutes=30), "Asia/Kolkata")


_ADDITIONAL_COLUMNS = {
    "students": (
        ("email", sa.Text(), True, None),
        ("email_verified", sa.Integer(), False, "0"),
        ("email_verified_at", sa.String(40), True, None),
    ),
    "orders": (
        ("location", sa.String(200), False, ""),
        ("pickup_date", sa.String(10), True, None),
        ("idempotency_key", sa.String(128), True, None),
        ("request_hash", sa.String(64), True, None),
    ),
    "order_items": (
        ("item_name", sa.String(100), True, None),
    ),
    "admin_mfa": (
        ("recovery_hash_key_id", sa.String(128), False, "legacy-v1"),
        ("last_totp_step", sa.Integer(), False, "-1"),
    ),
}


def _add_missing_columns(bind):
    inspector = inspect(bind)
    existing_tables = set(inspector.get_table_names())
    for table_name, columns in _ADDITIONAL_COLUMNS.items():
        if table_name not in existing_tables:
            continue
        existing_columns = {
            column["name"] for column in inspect(bind).get_columns(table_name)
        }
        for name, column_type, nullable, default in columns:
            if name not in existing_columns:
                op.add_column(
                    table_name,
                    sa.Column(
                        name,
                        column_type,
                        nullable=nullable,
                        server_default=default,
                    ),
                )
                existing_columns.add(name)


def _normalize_existing_emails(bind):
    rows = bind.execute(
        text("SELECT id,email FROM students WHERE email IS NOT NULL AND email!=''")
    ).mappings().all()
    seen = set()
    for row in rows:
        try:
            normalized = validate_email(
                row["email"], check_deliverability=False
            ).normalized.casefold()
        except EmailNotValidError:
            raise RuntimeError(
                "Existing student emails require manual normalization before migration."
            ) from None
        if normalized in seen:
            raise RuntimeError(
                "Existing student emails require manual normalization before migration."
            )
        seen.add(normalized)
        if normalized != row["email"]:
            bind.execute(
                text("UPDATE students SET email=:email WHERE id=:student_pk"),
                {"email": normalized, "student_pk": row["id"]},
            )


def _migrate_legacy_rows(bind):
    settings_row = bind.execute(
        text("SELECT value FROM settings WHERE key='timestamps_utc_migrated'")
    ).first()
    if settings_row is None:
        bind.execute(
            text(
                "INSERT INTO settings(key,value) "
                "VALUES('timestamps_utc_migrated','0') "
                "ON CONFLICT(key) DO NOTHING"
            )
        )
        settings_row = ("0",)

    if settings_row[0] != "1":
        orders = bind.execute(text("SELECT id,order_time FROM orders")).mappings().all()
        for order in orders:
            try:
                old_time = datetime.fromisoformat(order["order_time"])
            except (TypeError, ValueError):
                continue
            if old_time.tzinfo is None:
                old_time = old_time.replace(tzinfo=INDIA)
            bind.execute(
                text("UPDATE orders SET order_time=:order_time WHERE id=:order_id"),
                {
                    "order_time": old_time.astimezone(timezone.utc)
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "order_id": order["id"],
                },
            )
        bind.execute(
            text(
                "UPDATE settings SET value='1' "
                "WHERE key='timestamps_utc_migrated'"
            )
        )

    orders = bind.execute(
        text("SELECT id,order_time,pickup_date FROM orders WHERE pickup_date IS NULL")
    ).mappings().all()
    for order in orders:
        try:
            order_time = datetime.fromisoformat(
                order["order_time"].replace("Z", "+00:00")
            )
        except (AttributeError, TypeError, ValueError):
            continue
        if order_time.tzinfo is None:
            order_time = order_time.replace(tzinfo=INDIA)
        pickup_date = order_time.astimezone(INDIA).date().isoformat()
        bind.execute(
            text("UPDATE orders SET pickup_date=:pickup_date WHERE id=:order_id"),
            {"pickup_date": pickup_date, "order_id": order["id"]},
        )

    rows = bind.execute(
        text(
            """SELECT oi.id,oi.menu_item_id,m.name
               FROM order_items oi LEFT JOIN menu m ON m.id=oi.menu_item_id
               WHERE oi.item_name IS NULL"""
        )
    ).mappings().all()
    for row in rows:
        if row["name"] is not None:
            bind.execute(
                text("UPDATE order_items SET item_name=:name WHERE id=:item_id"),
                {"name": row["name"], "item_id": row["id"]},
            )

    legacy_orders = bind.execute(
        text("SELECT id FROM orders WHERE status='picked_up'")
    ).mappings().all()
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    for row in legacy_orders:
        bind.execute(
            text(
                """INSERT INTO order_status_history
                   (order_id,from_status,to_status,actor_identity,actor_role,created_at,ip_address)
                   VALUES(:order_id,'picked_up','collected','system:migration','system',:created_at,NULL)"""
            ),
            {"order_id": row["id"], "created_at": timestamp},
        )
    bind.execute(text("UPDATE orders SET status='collected' WHERE status='picked_up'"))

    passwords = bind.execute(
        text("SELECT id,password FROM students")
    ).mappings().all()
    for row in passwords:
        password = row["password"] or ""
        if not password.startswith(("scrypt:", "pbkdf2:")):
            bind.execute(
                text("UPDATE students SET password=:password WHERE id=:student_pk"),
                {
                    "password": generate_password_hash(password),
                    "student_pk": row["id"],
                },
            )


def _seed_defaults(bind):
    if bind.execute(text("SELECT COUNT(*) FROM menu")).scalar_one() == 0:
        bind.execute(
            metadata.tables["menu"].insert(),
            [
                {"name": "Veg Biryani", "description": "Aromatic basmati rice with vegetables", "price": 80, "category": "Main Course", "image_url": ""},
                {"name": "Chicken Biryani", "description": "Spicy chicken biryani with raita", "price": 120, "category": "Main Course", "image_url": ""},
                {"name": "Paneer Tikka", "description": "Grilled paneer with spices", "price": 100, "category": "Snacks", "image_url": ""},
                {"name": "Samosa (2 pcs)", "description": "Crispy fried samosas with chutney", "price": 30, "category": "Snacks", "image_url": ""},
                {"name": "Dosa", "description": "South Indian crispy dosa", "price": 60, "category": "Breakfast", "image_url": ""},
                {"name": "Idli (4 pcs)", "description": "Steamed rice cakes with sambhar", "price": 40, "category": "Breakfast", "image_url": ""},
                {"name": "Thali", "description": "Complete meal with rice, roti, dal, sabzi", "price": 90, "category": "Main Course", "image_url": ""},
                {"name": "Sandwich", "description": "Grilled vegetable sandwich", "price": 50, "category": "Snacks", "image_url": ""},
                {"name": "Chai", "description": "Hot Indian tea", "price": 15, "category": "Beverages", "image_url": ""},
                {"name": "Coffee", "description": "Hot coffee", "price": 20, "category": "Beverages", "image_url": ""},
                {"name": "Pasta", "description": "Italian style pasta with vegetables", "price": 70, "category": "Main Course", "image_url": ""},
                {"name": "Burger", "description": "Veg burger with fries", "price": 80, "category": "Snacks", "image_url": ""},
            ],
        )
    if bind.execute(text("SELECT id FROM capacity_guard WHERE id=1")).first() is None:
        bind.execute(capacity_guard.insert().values(id=1))


def upgrade():
    bind = op.get_bind()
    metadata.create_all(bind=bind, checkfirst=True)
    _add_missing_columns(bind)
    _normalize_existing_emails(bind)
    for table in metadata.tables.values():
        for index in table.indexes:
            index.create(bind=bind, checkfirst=True)
    _migrate_legacy_rows(bind)
    _seed_defaults(bind)


def downgrade():
    raise RuntimeError(
        "The initial application migration is irreversible; restore from a verified backup."
    )
