"""SQLAlchemy Core schema shared by the application and Alembic."""

from sqlalchemy import (
    CheckConstraint,
    Column,
    Float,
    ForeignKey,
    Float,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
)


metadata = MetaData(
    naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s",
    }
)

students = Table(
    "students",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("student_id", String(128), nullable=False, unique=True),
    Column("name", String(200), nullable=False),
    Column("phone", String(64), nullable=False),
    Column("password", Text, nullable=False),
    Column("email", String(320)),
    Column("email_verified", Integer, nullable=False, server_default="0"),
    Column("email_verified_at", String(40)),
    CheckConstraint("email_verified IN (0, 1)", name="email_verified_boolean"),
)
Index(
    "uq_students_normalized_email",
    students.c.email,
    unique=True,
    sqlite_where=students.c.email.is_not(None) & (students.c.email != ""),
    postgresql_where=students.c.email.is_not(None) & (students.c.email != ""),
)

menu = Table(
    "menu",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String(100), nullable=False),
    Column("description", String(500)),
    Column("price", Float(precision=53), nullable=False),
    Column("category", String(64), nullable=False),
    Column("available", Integer, nullable=False, server_default="1"),
    Column("image_url", String(500)),
    CheckConstraint("price >= 0", name="price_nonnegative"),
    CheckConstraint("available IN (0, 1)", name="available_boolean"),
)

orders = Table(
    "orders",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("student_name", String(200), nullable=False),
    Column("student_id", String(128), ForeignKey("students.student_id", ondelete="RESTRICT"), nullable=False),
    Column("phone", String(64), nullable=False),
    Column("order_time", String(40), nullable=False),
    Column("pickup_time", String(32), nullable=False),
    Column("total_amount", Float(precision=53), nullable=False),
    Column("status", String(16), nullable=False, server_default="pending"),
    Column("created_at", String(40)),
    Column("location", String(200), nullable=False, server_default=""),
    Column("pickup_date", String(10)),
    Column("idempotency_key", String(128)),
    Column("request_hash", String(64)),
    CheckConstraint("total_amount >= 0", name="total_nonnegative"),
    CheckConstraint(
        "status IN ('pending','approved','preparing','ready','collected','rejected','cancelled')",
        name="canonical_status",
    ),
)
Index("ix_orders_pickup_capacity", orders.c.pickup_date, orders.c.pickup_time, orders.c.status)
Index("ix_orders_student_created", orders.c.student_id, orders.c.created_at)
Index("uq_orders_idempotency_key", orders.c.idempotency_key, unique=True)

order_items = Table(
    "order_items",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("order_id", Integer, ForeignKey("orders.id", ondelete="CASCADE"), nullable=False),
    Column("menu_item_id", Integer, ForeignKey("menu.id", ondelete="RESTRICT"), nullable=False),
    Column("quantity", Integer, nullable=False),
    Column("price", Float(precision=53), nullable=False),
    Column("item_name", String(100)),
    CheckConstraint("quantity BETWEEN 1 AND 20", name="quantity_range"),
    CheckConstraint("price >= 0", name="price_nonnegative"),
)
Index("uq_order_items_order_menu", order_items.c.order_id, order_items.c.menu_item_id, unique=True)

settings = Table(
    "settings",
    metadata,
    Column("key", String(128), primary_key=True),
    Column("value", Text, nullable=False),
)

ratings = Table(
    "ratings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("order_id", Integer, ForeignKey("orders.id", ondelete="CASCADE"), nullable=False),
    Column("menu_item_id", Integer, ForeignKey("menu.id", ondelete="RESTRICT"), nullable=False),
    Column("student_id", String(128), ForeignKey("students.student_id", ondelete="RESTRICT"), nullable=False),
    Column("rating", Integer, nullable=False),
    Column("comment", String(500), server_default=""),
    Column("created_at", String(40), nullable=False),
    CheckConstraint("rating BETWEEN 1 AND 5", name="rating_range"),
)
Index("uq_ratings_order_menu", ratings.c.order_id, ratings.c.menu_item_id, unique=True)

order_status_history = Table(
    "order_status_history",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("order_id", Integer, ForeignKey("orders.id", ondelete="CASCADE"), nullable=False),
    Column("from_status", String(16)),
    Column("to_status", String(16), nullable=False),
    Column("actor_identity", String(200), nullable=False),
    Column("actor_role", String(32), nullable=False),
    Column("created_at", String(40), nullable=False),
    Column("ip_address", String(64)),
)

admin_mfa = Table(
    "admin_mfa",
    metadata,
    Column("username", String(128), primary_key=True),
    Column("secret_encrypted", Text, nullable=False),
    Column("enabled", Integer, nullable=False, server_default="0"),
    Column("recovery_hashes", Text, nullable=False, server_default="[]"),
    Column("recovery_hash_key_id", String(128), nullable=False, server_default="legacy-v1"),
    Column("last_totp_step", Integer, nullable=False, server_default="-1"),
    CheckConstraint("enabled IN (0, 1)", name="enabled_boolean"),
)

admin_mfa_enrollment = Table(
    "admin_mfa_enrollment",
    metadata,
    Column("username", String(128), primary_key=True),
    Column("secret_hash", String(64), nullable=False),
    Column("created_at", String(40), nullable=False),
    Column("expires_at", String(40), nullable=False),
    Column("consumed_at", String(40)),
)

mfa_key_registry = Table(
    "mfa_key_registry",
    metadata,
    Column("purpose", String(64), primary_key=True),
    Column("key_id", String(128), primary_key=True),
    Column("key_fingerprint", String(64), nullable=False),
)

rate_limit_buckets = Table(
    "rate_limit_buckets",
    metadata,
    Column("bucket_key", String(64), primary_key=True),
    Column("attempts", Text, nullable=False),
    Column("expires_at", Float, nullable=False),
)
Index("ix_rate_limit_buckets_expires_at", rate_limit_buckets.c.expires_at)

admin_audit_log = Table(
    "admin_audit_log",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("admin_identity", String(128), nullable=False),
    Column("action", String(128), nullable=False),
    Column("target_type", String(64), nullable=False),
    Column("target_id", String(128)),
    Column("created_at", String(40), nullable=False),
    Column("ip_address", String(64)),
    Column("before_json", Text),
    Column("after_json", Text),
)

student_email_verifications = Table(
    "student_email_verifications",
    metadata,
    Column(
        "student_id",
        String(128),
        ForeignKey("students.student_id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("created_at", String(40), nullable=False),
    Column("expires_at", String(40), nullable=False),
    Column("consumed_at", String(40)),
)

capacity_guard = Table(
    "capacity_guard",
    metadata,
    Column("id", Integer, primary_key=True),
    CheckConstraint("id = 1", name="singleton"),
)
