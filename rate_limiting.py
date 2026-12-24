import hashlib
import hmac
import json
import math
import time

from sqlalchemy.exc import SQLAlchemyError

from database import connect


class RateLimitBackendUnavailable(RuntimeError):
    pass


class DatabaseRateLimiter:
    def __init__(self, config, key, window_seconds=900):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("Rate-limit hashing requires a key of at least 32 bytes.")
        if not isinstance(window_seconds, int) or window_seconds <= 0:
            raise ValueError("Rate-limit window must be a positive integer.")
        self._config = config
        self._key = key
        self._window_seconds = window_seconds

    def _bucket_key(self, scope, client):
        message = f"{scope}\0{client}".encode("utf-8")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def allow(self, scope, client, limit, now=None):
        if not isinstance(limit, int) or limit <= 0:
            raise ValueError("Rate-limit maximum must be a positive integer.")
        supplied_now = None if now is None else float(now)
        initial_now = time.time() if supplied_now is None else supplied_now
        bucket_key = self._bucket_key(scope, client)
        conn = None
        try:
            conn = connect(self._config)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM rate_limit_buckets WHERE expires_at<=?",
                (initial_now,),
            )
            conn.execute(
                """INSERT INTO rate_limit_buckets(bucket_key,attempts,expires_at)
                   VALUES(?,'[]',?) ON CONFLICT(bucket_key) DO NOTHING""",
                (bucket_key, initial_now + self._window_seconds),
            )
            query = (
                "SELECT attempts FROM rate_limit_buckets WHERE bucket_key=?"
            )
            if conn.dialect_name == "postgresql":
                query += " FOR UPDATE"
            record = conn.execute(query, (bucket_key,)).fetchone()
            if not record:
                raise ValueError("Rate-limit bucket was not created.")
            now = time.time() if supplied_now is None else supplied_now
            cutoff = now - self._window_seconds
            events = json.loads(record["attempts"])
            if not isinstance(events, list):
                raise ValueError("Rate-limit bucket data is malformed.")
            if any(
                type(event) not in (int, float) or not math.isfinite(event)
                for event in events
            ):
                raise ValueError("Rate-limit bucket data is malformed.")
            events = [
                event for event in events
                if cutoff < event <= now
            ]
            allowed = len(events) < limit
            if allowed:
                events.append(now)
            expires_at = max(events, default=now) + self._window_seconds
            conn.execute(
                """UPDATE rate_limit_buckets SET attempts=?,expires_at=?
                   WHERE bucket_key=?""",
                (json.dumps(events, separators=(",", ":")), expires_at, bucket_key),
            )
            conn.commit()
            return allowed
        except (SQLAlchemyError, json.JSONDecodeError, TypeError, ValueError):
            if conn is not None and conn.in_transaction:
                conn.rollback()
            raise RateLimitBackendUnavailable(
                "Shared rate limiting is temporarily unavailable."
            ) from None
        finally:
            if conn is not None:
                conn.close()

    def clear(self, scope, client):
        conn = None
        try:
            conn = connect(self._config)
            conn.execute(
                "DELETE FROM rate_limit_buckets WHERE bucket_key=?",
                (self._bucket_key(scope, client),),
            )
            conn.commit()
        except SQLAlchemyError:
            if conn is not None and conn.in_transaction:
                conn.rollback()
            raise RateLimitBackendUnavailable(
                "Shared rate limiting is temporarily unavailable."
            ) from None
        finally:
            if conn is not None:
                conn.close()

    def reset(self):
        conn = None
        try:
            conn = connect(self._config)
            conn.execute("DELETE FROM rate_limit_buckets")
            conn.commit()
        except SQLAlchemyError:
            if conn is not None and conn.in_transaction:
                conn.rollback()
            raise RateLimitBackendUnavailable(
                "Shared rate limiting is temporarily unavailable."
            ) from None
        finally:
            if conn is not None:
                conn.close()
