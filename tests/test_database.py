from database import connect, database_url, upgrade_schema
from app import begin_order_submission, get_admin_mfa_for_update
from models import metadata
from sqlalchemy import create_mock_engine
import pytest


def test_postgres_url_adds_tls_and_connection_timeout_without_connecting():
    url = database_url({
        "DATABASE_URL": "postgresql://operator:private@example.test/campus",
        "DATABASE_SSLMODE": "require",
        "DATABASE_CONNECT_TIMEOUT": 7,
    })
    assert url.drivername == "postgresql+psycopg"
    assert url.query["sslmode"] == "require"
    assert url.query["connect_timeout"] == "7"
    assert "private" not in url.render_as_string(hide_password=True)


def test_sqlite_adapter_supports_executemany_returning_and_rollback(tmp_path):
    connection = connect({"DATABASE": str(tmp_path / "adapter.db"), "DATABASE_URL": None})
    try:
        connection.execute(
            "CREATE TABLE adapter_items(id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
        )
        connection.commit()
        connection.executemany(
            "INSERT INTO adapter_items(name) VALUES(?)",
            [("one",), ("two",)],
        )
        inserted = connection.execute(
            "INSERT INTO adapter_items(name) VALUES(?) RETURNING id,name",
            ("three",),
        ).fetchone()
        assert inserted[0] == inserted["id"] == 3
        assert inserted["name"] == "three"
        connection.rollback()
        assert connection.execute(
            "SELECT COUNT(*) FROM adapter_items"
        ).fetchone()[0] == 0
    finally:
        connection.close()


def test_postgres_order_submission_locks_the_capacity_guard():
    class Result:
        def fetchone(self):
            return {"id": 1}

    class Connection:
        dialect_name = "postgresql"

        def __init__(self):
            self.statements = []

        def execute(self, statement):
            self.statements.append(statement)
            return Result()

    connection = Connection()
    begin_order_submission(connection)
    assert connection.statements == [
        "BEGIN IMMEDIATE",
        "SELECT id FROM capacity_guard WHERE id=1 FOR UPDATE",
    ]


def test_sqlite_order_submission_uses_database_write_lock():
    class Connection:
        dialect_name = "sqlite"

        def __init__(self):
            self.statements = []

        def execute(self, statement):
            self.statements.append(statement)

    connection = Connection()
    begin_order_submission(connection)
    assert connection.statements == ["BEGIN IMMEDIATE"]


@pytest.mark.parametrize(
    ("dialect_name", "expected_statement"),
    [
        (
            "postgresql",
            "SELECT * FROM admin_mfa WHERE username=? FOR UPDATE",
        ),
        ("sqlite", "SELECT * FROM admin_mfa WHERE username=?"),
    ],
)
def test_admin_mfa_row_lock_is_postgres_specific(dialect_name, expected_statement):
    class Result:
        def fetchone(self):
            return {"username": "pytest-admin"}

    class Connection:
        def __init__(self):
            self.dialect_name = dialect_name
            self.statements = []

        def execute(self, statement, parameters):
            self.statements.append((statement, parameters))
            return Result()

    connection = Connection()
    record = get_admin_mfa_for_update(connection, "pytest-admin")
    assert record["username"] == "pytest-admin"
    assert connection.statements == [
        (expected_statement, ("pytest-admin",)),
    ]


def test_schema_upgrade_uses_explicit_database_config_over_environment_url(
    tmp_path, monkeypatch
):
    database_path = tmp_path / "explicit-upgrade.db"
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql://127.0.0.1:1/should-not-be-used"
    )
    upgrade_schema({"DATABASE": str(database_path), "DATABASE_URL": None})

    connection = connect({"DATABASE": str(database_path), "DATABASE_URL": None})
    try:
        revision = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()[0]
        assert revision == "0002_shared_rate_limits"
        assert connection.execute(
            "SELECT COUNT(*) FROM capacity_guard WHERE id=1"
        ).fetchone()[0] == 1
    finally:
        connection.close()


def test_postgres_schema_ddl_compiles_without_connecting():
    statements = []
    engine = create_mock_engine(
        "postgresql+psycopg://",
        lambda statement, *args, **kwargs: statements.append(
            str(statement.compile(dialect=engine.dialect))
        ),
    )
    metadata.create_all(engine, checkfirst=False)

    assert any("CREATE TABLE orders" in statement for statement in statements)
    assert any(
        "CREATE UNIQUE INDEX uq_orders_idempotency_key" in statement
        for statement in statements
    )
    assert any(
        "CREATE TABLE capacity_guard" in statement
        for statement in statements
    )
