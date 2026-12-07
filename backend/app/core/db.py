"""One connection pool per distinct database, shared by every store.

A fresh TCP+TLS connection per call is fine for a local SQLite file; it is not fine
for a networked Postgres call on every request. Pools are created lazily, keyed by
connection string, and reused for the life of the process (or, in tests, for the
life of the test session, since every test builds its own `Settings` pointed at the
same database).

Schema creation is bootstrapped here too, once per distinct database on first use,
rather than once per store instance: unlike the old per-call SQLite connections (where
re-running ten idempotent `CREATE TABLE IF NOT EXISTS` statements was essentially free),
doing that on every pooled-store construction against a networked database would be
wasteful, and the tables now have cross-references (`alert_notes` -> `users`, for
example) that are simplest to get right in one ordered script.
"""

import threading

from psycopg.rows import DictRow, dict_row
from psycopg_pool import ConnectionPool

_pools: dict[str, ConnectionPool] = {}
_lock = threading.Lock()

# Executed in order: later statements reference earlier tables (users -> alerts ->
# alert_notes / alert_status_history), so the order is not arbitrary.
_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        created_at TEXT NOT NULL,
        occurred_at TEXT,
        severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
        confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
        category TEXT NOT NULL,
        source TEXT NOT NULL,
        asset TEXT,
        title TEXT NOT NULL,
        evidence TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open'
            CHECK (status IN ('open', 'acknowledged', 'false_positive', 'resolved')),
        demo BOOLEAN NOT NULL DEFAULT FALSE,
        fingerprint TEXT,
        -- NULL for alerts the startup seed created; every upload now requires a user.
        created_by_user_id INTEGER REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS alerts_created_at ON alerts (created_at)",
    "CREATE INDEX IF NOT EXISTS alerts_severity ON alerts (severity)",
    "CREATE UNIQUE INDEX IF NOT EXISTS alerts_fingerprint ON alerts (fingerprint)"
    " WHERE fingerprint IS NOT NULL",
    """
    CREATE TABLE IF NOT EXISTS alert_notes (
        id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        alert_id INTEGER NOT NULL REFERENCES alerts (id),
        created_at TEXT NOT NULL,
        text TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 2000),
        author_user_id INTEGER REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS alert_notes_alert ON alert_notes (alert_id)",
    """
    CREATE TABLE IF NOT EXISTS alert_status_history (
        id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        alert_id INTEGER NOT NULL REFERENCES alerts (id),
        status TEXT NOT NULL
            CHECK (status IN ('open', 'acknowledged', 'false_positive', 'resolved')),
        changed_by_user_id INTEGER REFERENCES users (id),
        changed_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS alert_status_history_alert ON alert_status_history (alert_id)",
    # One shared function raises for any attempted UPDATE/DELETE on an append-only table.
    """
    CREATE OR REPLACE FUNCTION forbid_change() RETURNS TRIGGER AS $$
    BEGIN
        RAISE EXCEPTION 'append-only: % not allowed on %', TG_OP, TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql
    """,
    "DROP TRIGGER IF EXISTS alert_notes_no_update ON alert_notes",
    "CREATE TRIGGER alert_notes_no_update BEFORE UPDATE ON alert_notes"
    " FOR EACH ROW EXECUTE FUNCTION forbid_change()",
    "DROP TRIGGER IF EXISTS alert_notes_no_delete ON alert_notes",
    "CREATE TRIGGER alert_notes_no_delete BEFORE DELETE ON alert_notes"
    " FOR EACH ROW EXECUTE FUNCTION forbid_change()",
    "DROP TRIGGER IF EXISTS alert_status_history_no_update ON alert_status_history",
    "CREATE TRIGGER alert_status_history_no_update BEFORE UPDATE ON alert_status_history"
    " FOR EACH ROW EXECUTE FUNCTION forbid_change()",
    "DROP TRIGGER IF EXISTS alert_status_history_no_delete ON alert_status_history",
    "CREATE TRIGGER alert_status_history_no_delete BEFORE DELETE ON alert_status_history"
    " FOR EACH ROW EXECUTE FUNCTION forbid_change()",
    """
    CREATE TABLE IF NOT EXISTS threat_intel_iocs (
        source TEXT NOT NULL,
        ioc_type TEXT NOT NULL CHECK (ioc_type IN ('ip', 'domain', 'url')),
        value TEXT NOT NULL,
        first_seen TEXT,
        fetched_at TEXT NOT NULL,
        malware TEXT,
        confidence INTEGER CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 100),
        PRIMARY KEY (source, ioc_type, value)
    )
    """,
    "CREATE INDEX IF NOT EXISTS threat_intel_iocs_lookup ON threat_intel_iocs (ioc_type, value)",
    """
    CREATE TABLE IF NOT EXISTS threat_intel_feeds (
        source TEXT PRIMARY KEY,
        last_attempt_at TEXT NOT NULL,
        last_success_at TEXT,
        last_error TEXT,
        ioc_count INTEGER NOT NULL DEFAULT 0
    )
    """,
    # No foreign key to `alerts` here, deliberately matching the pre-Postgres schema:
    # analyst-service tests exercise this cache against a `StoredAlert` built directly in
    # memory, never persisted through `AlertStore`, and that decoupling is intentional.
    """
    CREATE TABLE IF NOT EXISTS alert_analyses (
        alert_id INTEGER PRIMARY KEY,
        provider TEXT NOT NULL,
        evidence_hash TEXT NOT NULL,
        report TEXT NOT NULL,
        created_at TEXT NOT NULL,
        retry_after TEXT
    )
    """,
)


_SCHEMA_SCRIPT = ";".join(_SCHEMA_STATEMENTS)


def _ensure_schema(pool: ConnectionPool) -> None:
    # One round trip for the whole script (a parameterless execute may hold several
    # statements); against a networked database, thirty round trips cost seconds.
    with pool.connection() as connection:
        connection.execute(_SCHEMA_SCRIPT)


# Neon's free-tier compute suspends after about five idle minutes and terminates every
# open session (`AdminShutdown`); a pooled connection can be dead long before anyone asks
# for it. The checkout `check` below is what actually guarantees a live connection; these
# limits only keep surplus connections from sitting idle past the suspend window.
# `max_lifetime` is deliberately long: recycling a connection opens a new one, which wakes
# a suspended Neon compute and would burn the free tier's compute hours for nothing.
_POOL_MAX_IDLE_SECONDS = 180.0
_POOL_MAX_LIFETIME_SECONDS = 1800.0


def open_pool(database_url: str) -> ConnectionPool[DictRow]:
    """Opens a pool with this application's connection settings (no schema bootstrap).

    Each checkout first runs a cheap liveness check, so a connection the server dropped
    while it sat idle is discarded and replaced instead of failing the caller's query.
    """
    return ConnectionPool(
        database_url,
        min_size=1,
        max_size=5,
        max_idle=_POOL_MAX_IDLE_SECONDS,
        max_lifetime=_POOL_MAX_LIFETIME_SECONDS,
        check=ConnectionPool.check_connection,
        kwargs={"row_factory": dict_row, "autocommit": False},
        open=True,
    )


def get_pool(database_url: str) -> ConnectionPool[DictRow]:
    """Returns the pool for this connection string, creating and schema-checking it once."""
    with _lock:
        pool = _pools.get(database_url)
        if pool is None:
            pool = open_pool(database_url)
            _ensure_schema(pool)
            _pools[database_url] = pool
        return pool


def close_all_pools() -> None:
    """Closes every pool created so far. Used at test-session teardown."""
    with _lock:
        for pool in _pools.values():
            pool.close()
        _pools.clear()
