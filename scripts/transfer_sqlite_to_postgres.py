"""Transfer a migrated SQLite database into a new PostgreSQL database."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import sys

from sqlalchemy import text

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from database import get_engine, upgrade_schema
from models import metadata


SEED_MENU = (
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
)

TRANSFER_ORDER = (
    "students",
    "menu",
    "settings",
    "capacity_guard",
    "admin_mfa",
    "admin_mfa_enrollment",
    "mfa_key_registry",
    "orders",
    "order_items",
    "ratings",
    "order_status_history",
    "admin_audit_log",
    "student_email_verifications",
)


def update_digest(digest, payload):
    digest.update(len(payload).to_bytes(8, "big"))
    digest.update(payload)


def ordered_select(table):
    primary_key = list(table.primary_key.columns)
    if not primary_key:
        raise RuntimeError(f"Transfer table {table.name} has no primary key.")
    columns = ", ".join(f'"{column.name}"' for column in table.columns)
    ordering = ", ".join(f'"{column.name}"' for column in primary_key)
    return f'SELECT {columns} FROM "{table.name}" ORDER BY {ordering}'


def check_source_schema(source):
    existing = {
        row[0]
        for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    missing_tables = set(TRANSFER_ORDER) - existing
    if missing_tables:
        raise RuntimeError("The SQLite source must be upgraded before transfer.")
    for table_name in TRANSFER_ORDER:
        columns = {
            row[1]
            for row in source.execute(f'PRAGMA table_info("{table_name}")').fetchall()
        }
        required = set(metadata.tables[table_name].columns.keys())
        if not required.issubset(columns):
            raise RuntimeError("The SQLite source must be upgraded before transfer.")
    if source.execute("PRAGMA foreign_key_check").fetchone():
        raise RuntimeError("The SQLite source contains foreign-key violations.")
    if source.execute(
        "SELECT 1 FROM orders WHERE status='picked_up' LIMIT 1"
    ).fetchone():
        raise RuntimeError("The SQLite source has not completed the order-status migration.")


def verify_target_is_fresh(connection):
    for table_name in TRANSFER_ORDER:
        table = metadata.tables[table_name]
        count = connection.execute(
            text(f'SELECT COUNT(*) FROM "{table_name}"')
        ).scalar_one()
        if table_name not in {"menu", "settings", "capacity_guard"} and count:
            raise RuntimeError(
                "The PostgreSQL target contains application data; transfer stopped."
            )

    expected_menu = [
        {
            "id": index,
            "name": name,
            "description": description,
            "price": price,
            "category": category,
            "available": 1,
            "image_url": image_url,
        }
        for index, (name, description, price, category, image_url) in enumerate(
            SEED_MENU, 1
        )
    ]
    actual_menu = connection.execute(
        text(
            """SELECT id,name,description,price,category,available,image_url
               FROM menu ORDER BY id"""
        )
    ).mappings().all()
    if [dict(row) for row in actual_menu] != expected_menu:
        raise RuntimeError(
            "The PostgreSQL target menu is not the untouched migration seed."
        )
    settings = connection.execute(
        text("SELECT key,value FROM settings ORDER BY key")
    ).all()
    if settings != [("timestamps_utc_migrated", "1")]:
        raise RuntimeError(
            "The PostgreSQL target settings are not the untouched migration seed."
        )
    guard_rows = connection.execute(
        text("SELECT id FROM capacity_guard ORDER BY id")
    ).all()
    if guard_rows != [(1,)]:
        raise RuntimeError(
            "The PostgreSQL capacity guard is not the untouched migration seed."
        )


def copy_table(source, target_connection, table):
    source_rows = source.execute(ordered_select(table))
    digest = hashlib.sha256()
    count = 0
    columns = [column.name for column in table.columns]
    while True:
        batch = source_rows.fetchmany(500)
        if not batch:
            break
        records = [
            {column: row[column] for column in columns}
            for row in batch
        ]
        for record in records:
            update_digest(
                digest,
                json.dumps(
                    [record[column] for column in columns],
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                ).encode("utf-8"),
            )
        target_connection.execute(table.insert(), records)
        count += len(records)
    return count, digest.hexdigest()


def digest_source_table(source, table):
    digest = hashlib.sha256()
    count = 0
    rows = source.execute(ordered_select(table))
    columns = [column.name for column in table.columns]
    while True:
        batch = rows.fetchmany(500)
        if not batch:
            break
        for row in batch:
            update_digest(
                digest,
                json.dumps(
                    [row[column] for column in columns],
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                ).encode("utf-8"),
            )
            count += 1
    return count, digest.hexdigest()


def verify_target_table(connection, table):
    digest = hashlib.sha256()
    count = 0
    result = connection.execute(text(ordered_select(table)))
    for row in result.mappings():
        payload = json.dumps(
            [row[column.name] for column in table.columns],
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        update_digest(digest, payload)
        count += 1
    return count, digest.hexdigest()


def advance_postgres_sequences(connection):
    for table_name in TRANSFER_ORDER:
        table = metadata.tables[table_name]
        if "id" not in table.c or not table.c.id.autoincrement:
            continue
        connection.execute(
            text(
                """SELECT setval(
                       pg_get_serial_sequence(:table_name, 'id'),
                       COALESCE(MAX(id), 1),
                       MAX(id) IS NOT NULL
                   ) FROM "%s" """ % table_name
            ),
            {"table_name": table_name},
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="Path to a disposable SQLite copy that has completed db-upgrade.",
    )
    args = parser.parse_args()
    source_path = args.source.resolve(strict=True)
    database_url = os.environ.get("DATABASE_URL", "")
    if not database_url.startswith(("postgres://", "postgresql://", "postgresql+")):
        raise RuntimeError("Set DATABASE_URL to the dedicated PostgreSQL target.")

    import app as campus

    config = campus.app.config
    upgrade_schema(config)
    source_uri = source_path.as_uri() + "?mode=ro"
    source = sqlite3.connect(source_uri, uri=True)
    source.row_factory = sqlite3.Row
    try:
        check_source_schema(source)
        for row in source.execute(
            "SELECT secret_encrypted FROM admin_mfa WHERE secret_encrypted IS NOT NULL"
        ):
            campus.decrypt_totp_secret(row["secret_encrypted"])
        for row in source.execute(
            "SELECT DISTINCT recovery_hash_key_id FROM admin_mfa "
            "WHERE recovery_hashes!='[]'"
        ):
            campus.recovery_hmac_key_for(row["recovery_hash_key_id"])
        configured_keys = {
            ("totp-encryption", "v1"): campus.app.config["TOTP_ENCRYPTION_KEY"],
            (
                "recovery-hmac",
                campus.app.config["RECOVERY_CODE_HMAC_KEY_ID"],
            ): campus.app.config["RECOVERY_CODE_HMAC_KEY"],
        }
        if campus.app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"] is not None:
            configured_keys[(
                "recovery-hmac",
                campus.app.config["LEGACY_RECOVERY_CODE_HMAC_KEY_ID"],
            )] = campus.app.config["LEGACY_RECOVERY_CODE_HMAC_KEY"]
        for row in source.execute(
            "SELECT purpose,key_id,key_fingerprint FROM mfa_key_registry"
        ):
            material = configured_keys.get((row["purpose"], row["key_id"]))
            if material is not None and not hmac.compare_digest(
                hashlib.sha256(material).hexdigest(), row["key_fingerprint"]
            ):
                raise RuntimeError(
                    "Configured MFA keys do not match the SQLite key registry."
                )

        engine = get_engine(config)
        expected = {
            table_name: digest_source_table(
                source, metadata.tables[table_name]
            )
            for table_name in TRANSFER_ORDER
        }
        already_transferred = False
        with engine.begin() as target:
            if all(
                verify_target_table(target, metadata.tables[table_name])
                == expected[table_name]
                for table_name in TRANSFER_ORDER
            ):
                already_transferred = True
            else:
                verify_target_is_fresh(target)
                for table_name in reversed(TRANSFER_ORDER):
                    if table_name in {"menu", "settings", "capacity_guard"}:
                        target.execute(metadata.tables[table_name].delete())
                copied = {}
                for table_name in TRANSFER_ORDER:
                    table = metadata.tables[table_name]
                    copied[table_name] = copy_table(source, target, table)
                if copied != expected:
                    raise RuntimeError("Source row verification failed during transfer.")
                for table_name in TRANSFER_ORDER:
                    table = metadata.tables[table_name]
                    actual = verify_target_table(target, table)
                    if actual != expected[table_name]:
                        raise RuntimeError(
                            f"Data verification failed for table {table_name}."
                        )
                advance_postgres_sequences(target)
        state = "already matched" if already_transferred else "completed"
        print(
            f"Transfer {state}; row counts and checksums matched for "
            f"{len(TRANSFER_ORDER)} tables."
        )
    finally:
        source.close()



if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        diagnostic = str(exc)

        # Redact sensitive environment variables before displaying errors.
        sensitive_names = (
            "DATABASE_URL",
            "SECRET_KEY",
            "ADMIN_PASSWORD",
            "TOTP_ENCRYPTION_KEY",
            "RECOVERY_CODE_HMAC_KEY",
            "LEGACY_RECOVERY_CODE_HMAC_KEY",
            "RATE_LIMIT_HMAC_KEY",
        )

        for name in sensitive_names:
            secret = os.environ.get(name, "")
            if secret:
                diagnostic = diagnostic.replace(secret, "[REDACTED]")

        print(
            f"Transfer failed: {type(exc).__name__}",
            file=sys.stderr,
        )
        print(
            f"Diagnostic: {diagnostic}",
            file=sys.stderr,
        )
        print(
            "Transfer transaction was rolled back if an error occurred "
            "inside the transfer transaction.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
