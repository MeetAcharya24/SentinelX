import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import psycopg
import pytest
from dotenv import dotenv_values
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.pq import TransactionStatus
from psycopg.rows import DictRow, dict_row

from app.auth.passwords import hash_password
from app.auth.store import User, UserStore
from app.auth.tokens import COOKIE_NAME, issue_token
from app.core import db
from app.core.config import REPO_ROOT, Settings
from app.core.db import close_all_pools, get_pool
from app.main import create_app
from app.ml.schema import (
    ATTACK_CATEGORY_COLUMN,
    ID_COLUMN,
    LABEL_COLUMN,
    NORMAL_CATEGORY,
    NUMERIC_FEATURES,
)

# Tables truncated before each test, in an order that satisfies every foreign key.
_APP_TABLES = (
    "alert_notes",
    "alert_status_history",
    "alert_analyses",
    "alerts",
    "threat_intel_iocs",
    "threat_intel_feeds",
    "users",
)


def _test_database_url() -> str:
    """A Postgres database reserved for tests, read from `.env` (never from chat).

    Kept separate from `DATABASE_URL` on purpose: tests truncate every table before
    each run, which must never happen to the real development database.
    """
    url = os.environ.get("TEST_DATABASE_URL") or dotenv_values(REPO_ROOT / ".env").get(
        "TEST_DATABASE_URL"
    )
    if not url:
        pytest.exit(
            "TEST_DATABASE_URL is not set. Point it at a Postgres database reserved for "
            "tests (for example a second Neon branch) in the repository's .env file.",
            returncode=1,
        )
    return url


TEST_DATABASE_URL = _test_database_url()
TEST_JWT_SECRET = "test-only-secret-" + "x" * 32


@pytest.fixture
def make_settings() -> Callable[..., Settings]:
    """Builds settings isolated from any local `.env` file and from ambient secrets."""

    def _make(**overrides: object) -> Settings:
        return Settings(
            _env_file=None,
            **{
                "app_env": "test",
                "database_url": TEST_DATABASE_URL,
                "jwt_secret": TEST_JWT_SECRET,
                # The cheapest bcrypt cost keeps signup and login tests fast; the real
                # default (12) is covered by a test of its own.
                "bcrypt_rounds": 4,
                # Off unless a test is about the cap, so uploads in other tests never trip it.
                "uploads_per_user_per_hour": 0,
                **overrides,
            },
        )

    return _make


TEST_PASSWORD = "correct horse battery"
TEST_EMAIL = "analyst@example.com"


def log_in(client: TestClient, settings: Settings, email: str = TEST_EMAIL) -> User:
    """Gives the client a valid session cookie for `email`, creating the account if needed.

    Builds the session directly (no signup request), so it costs no rate-limit tokens and
    can be repeated for the same account within one test.
    """
    store = UserStore(get_pool(settings.database_url))
    found = store.credentials(email)
    user = (
        found[0]
        if found is not None
        else store.create(email, hash_password(TEST_PASSWORD, settings.bcrypt_rounds))
    )
    token = issue_token(user.id, settings.jwt_secret.get_secret_value(), timedelta(days=1))
    client.cookies.set(COOKIE_NAME, token)
    return user


class _SavepointPool:
    """Stands in for the real pool during tests: every `connection()` block runs on one
    shared connection, inside the test's open transaction, as a savepoint.

    Savepoints behave like the commit/rollback the stores rely on: a block that
    finishes is kept for the rest of the test, and one that raises (an append-only
    trigger firing, a constraint violation) is undone, exactly as in production.
    """

    def __init__(self, connection: psycopg.Connection[DictRow]) -> None:
        self._connection = connection

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection[DictRow]]:
        # `transaction()` on a connection with nothing open would start, and then
        # commit, a real transaction; one cheap statement opens the test's own first.
        if self._connection.info.transaction_status == TransactionStatus.IDLE:
            self._connection.execute("SELECT 1")
        with self._connection.transaction():
            yield self._connection

    def close(self) -> None:
        self._connection.close()


@pytest.fixture(scope="session")
def _test_connection() -> Iterator[psycopg.Connection[DictRow]]:
    """One connection for the whole session; every test runs in a transaction it rolls back.

    The schema is created, and leftovers from earlier runs cleared, through the real
    pool first (committed); only then is the pool swapped for the savepoint stand-in.
    """
    real_pool = get_pool(TEST_DATABASE_URL)
    with real_pool.connection() as connection:
        connection.execute(f"TRUNCATE {', '.join(_APP_TABLES)} RESTART IDENTITY CASCADE")
    connection = psycopg.connect(TEST_DATABASE_URL, row_factory=dict_row, autocommit=False)
    db._pools[TEST_DATABASE_URL] = _SavepointPool(connection)  # type: ignore[assignment]
    yield connection
    db._pools[TEST_DATABASE_URL] = real_pool
    connection.close()
    close_all_pools()


@pytest.fixture(autouse=True)
def _isolated_database(_test_connection: psycopg.Connection[DictRow]) -> Iterator[None]:
    """Rolls back whatever the test did, so nothing persists into the next test.

    The transaction opens lazily on a test's first database call (`_SavepointPool`), so a
    test that never touches the database costs no round trip. Identity counters are not
    rolled back; no test depends on a particular id.
    """
    yield
    _test_connection.rollback()


@pytest.fixture
def data_dir() -> Path:
    """Location of the locally downloaded datasets, which may be absent."""
    return Settings(_env_file=None, database_url=TEST_DATABASE_URL).data_dir


@pytest.fixture
def make_flows() -> Callable[..., pd.DataFrame]:
    """Builds synthetic rows shaped like the UNSW-NB15 split files."""

    def _make(rows: int = 50, **columns: object) -> pd.DataFrame:
        rng = np.random.default_rng(seed=7)
        labels = np.asarray(columns.get(LABEL_COLUMN, rng.integers(0, 2, size=rows)))
        generated = {
            ID_COLUMN: np.arange(1, rows + 1),
            "proto": rng.choice(["tcp", "udp", "arp"], size=rows),
            "service": rng.choice(["-", "dns", "http"], size=rows),
            "state": rng.choice(["FIN", "INT", "CON"], size=rows),
            **{name: rng.integers(0, 1000, size=rows) for name in NUMERIC_FEATURES},
            "dur": rng.random(rows),
            ATTACK_CATEGORY_COLUMN: np.where(labels == 0, NORMAL_CATEGORY, "Generic"),
            LABEL_COLUMN: labels,
        }
        return pd.DataFrame({**generated, **columns})

    return _make


@pytest.fixture
def app(make_settings: Callable[..., Settings]) -> FastAPI:
    return create_app(make_settings())


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)
