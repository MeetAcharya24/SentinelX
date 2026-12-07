"""The real connection pool against a database that drops idle connections.

Neon's free-tier compute suspends when idle and terminates its connections with
`AdminShutdown`. Every other test runs on a savepoint stand-in for the pool, so this
module builds genuine pools and kills their connections from a second session.
"""

import time
from collections.abc import Iterator
from contextlib import ExitStack

import psycopg
import pytest
from psycopg_pool import ConnectionPool

from app.core.db import open_pool
from tests.conftest import TEST_DATABASE_URL

_SERVER_SIDE_DEATH_TIMEOUT_SECONDS = 10.0


@pytest.fixture
def pool() -> Iterator[ConnectionPool]:
    opened = open_pool(TEST_DATABASE_URL)
    yield opened
    opened.close()


def _idle_backend_pids(pool: ConnectionPool) -> set[int]:
    """The server session of every connection the pool is holding idle right now."""
    pool.wait()
    with ExitStack() as stack:
        held = [
            stack.enter_context(pool.connection())
            for _ in range(pool.get_stats()["pool_available"])
        ]
        return {c.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"] for c in held}


def _terminate_and_wait(pids: set[int]) -> None:
    """Ends backends as an administrator would, and waits until the server has dropped them."""
    with psycopg.connect(TEST_DATABASE_URL, autocommit=True) as admin:
        for pid in pids:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
        deadline = time.monotonic() + _SERVER_SIDE_DEATH_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            alive = admin.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE pid = ANY(%s)", (list(pids),)
            ).fetchone()[0]
            if alive == 0:
                return
            time.sleep(0.05)
    pytest.fail(f"backends {pids} were still alive after pg_terminate_backend")


def test_pool_replaces_a_connection_the_server_terminated_while_idle(pool: ConnectionPool) -> None:
    # Arrange: the pool holds idle connections, then the server ends every one of them.
    dead_pids = _idle_backend_pids(pool)
    _terminate_and_wait(dead_pids)

    # Act: the next caller checks a connection out.
    with pool.connection() as connection:
        answer = connection.execute("SELECT pg_backend_pid() AS pid, 1 AS one").fetchone()

    # Assert: it got a working connection, and it is a new session rather than a dead one.
    assert answer["one"] == 1
    assert answer["pid"] not in dead_pids


def test_pool_recycles_connections_before_the_database_is_likely_to_drop_them(
    pool: ConnectionPool,
) -> None:
    assert pool.max_idle <= 240
    assert pool.max_lifetime <= 1800
