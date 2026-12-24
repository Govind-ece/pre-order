"""SQLAlchemy engine and a small parameterized SQL compatibility connection."""

import threading
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import InvalidRequestError


_engines = {}
_engines_lock = threading.Lock()


class RowAdapter:
    def __init__(self, row):
        self._row = row
        self._values = tuple(row)
        self._mapping = row._mapping

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._values[key]
        return self._mapping[key]

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return self._mapping.keys()


class ResultAdapter:
    def __init__(self, result):
        self._result = result

    @property
    def rowcount(self):
        return self._result.rowcount if self._result is not None else -1

    @property
    def lastrowid(self):
        if self._result is None:
            return None
        try:
            return self._result.lastrowid
        except (AttributeError, InvalidRequestError):
            return None

    def fetchone(self):
        row = self._result.fetchone()
        return RowAdapter(row) if row is not None else None

    def fetchall(self):
        return [RowAdapter(row) for row in self._result.fetchall()]

    def __iter__(self):
        for row in self._result:
            yield RowAdapter(row)


class DatabaseConnection:
    def __init__(self, connection):
        self._connection = connection
        self.dialect_name = connection.dialect.name

    @property
    def in_transaction(self):
        return self._connection.in_transaction()

    def _bind_qmark_parameters(self, sql, parameters):
        if isinstance(parameters, dict):
            return sql, parameters
        values = tuple(parameters or ())
        binds = {}
        output = []
        quote = None
        index = 0
        position = 0
        while position < len(sql):
            char = sql[position]
            if quote:
                output.append(char)
                if char == quote:
                    if position + 1 < len(sql) and sql[position + 1] == quote:
                        output.append(sql[position + 1])
                        position += 2
                        continue
                    quote = None
            elif char in {"'", '"'}:
                quote = char
                output.append(char)
            elif char == "?":
                if index >= len(values):
                    raise ValueError("SQL parameter count does not match placeholders.")
                name = f"p{index}"
                output.append(f":{name}")
                binds[name] = values[index]
                index += 1
            else:
                output.append(char)
            position += 1
        if index != len(values):
            raise ValueError("SQL parameter count does not match placeholders.")
        return "".join(output), binds

    def execute(self, sql, parameters=()):
        if sql.strip().upper() in {"BEGIN", "BEGIN IMMEDIATE"}:
            if not self.in_transaction:
                if self.dialect_name == "sqlite" and sql.strip().upper() == "BEGIN IMMEDIATE":
                    result = self._connection.exec_driver_sql("BEGIN IMMEDIATE")
                    return ResultAdapter(result)
                self._connection.begin()
            return ResultAdapter(None)
        statement, binds = self._bind_qmark_parameters(sql, parameters)
        return ResultAdapter(self._connection.execute(text(statement), binds))

    def executemany(self, sql, parameter_sets):
        parameter_sets = list(parameter_sets)
        if not parameter_sets:
            return ResultAdapter(None)
        statement, first_binds = self._bind_qmark_parameters(sql, parameter_sets[0])
        bind_sets = [first_binds]
        for parameters in parameter_sets[1:]:
            _, binds = self._bind_qmark_parameters(sql, parameters)
            bind_sets.append(binds)
        return ResultAdapter(self._connection.execute(text(statement), bind_sets))

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()


def database_url(config):
    configured_url = config.get("DATABASE_URL")
    if configured_url:
        if configured_url.startswith("postgres://"):
            configured_url = "postgresql+psycopg://" + configured_url[len("postgres://"):]
        elif configured_url.startswith("postgresql://"):
            configured_url = "postgresql+psycopg://" + configured_url[len("postgresql://"):]
        url = make_url(configured_url)
        sslmode = config.get("DATABASE_SSLMODE")
        if url.get_backend_name() == "postgresql":
            query = {}
            if sslmode and "sslmode" not in url.query:
                query["sslmode"] = sslmode
            if "connect_timeout" not in url.query:
                query["connect_timeout"] = str(
                    int(config.get("DATABASE_CONNECT_TIMEOUT", 10))
                )
            if query:
                url = url.update_query_dict(query)
        return url

    path = Path(config["DATABASE"]).resolve()
    return make_url(f"sqlite+pysqlite:///{path.as_posix()}")


def get_engine(config):
    url = database_url(config)
    key = url.render_as_string(hide_password=False)
    with _engines_lock:
        engine = _engines.get(key)
        if engine is not None:
            return engine
        options = {
            "pool_pre_ping": True,
            "pool_size": int(config.get("DATABASE_POOL_SIZE", 5)),
            "max_overflow": int(config.get("DATABASE_MAX_OVERFLOW", 5)),
            "pool_timeout": int(config.get("DATABASE_CONNECT_TIMEOUT", 10)),
            "pool_recycle": 1800,
        }
        if url.get_backend_name() == "sqlite":
            options["connect_args"] = {"timeout": 15, "check_same_thread": False}
        engine = create_engine(url, **options)
        if url.get_backend_name() == "sqlite":
            @event.listens_for(engine, "connect")
            def enable_foreign_keys(dbapi_connection, _connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys = ON")
                cursor.close()
        _engines[key] = engine
        return engine


def connect(config):
    return DatabaseConnection(get_engine(config).connect())


def upgrade_schema(config):
    from alembic import command
    from alembic.config import Config

    migration_config = Config(str(Path(__file__).resolve().parent / "alembic.ini"))
    url = database_url(config).render_as_string(hide_password=False)
    migration_config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    command.upgrade(migration_config, "head")


def dispose_engines():
    with _engines_lock:
        engines = list(_engines.values())
        _engines.clear()
    for engine in engines:
        engine.dispose()
