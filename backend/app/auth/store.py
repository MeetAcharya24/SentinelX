"""Persistence for user accounts."""

from dataclasses import dataclass
from datetime import UTC, datetime

from psycopg.rows import DictRow
from psycopg_pool import ConnectionPool


class EmailTaken(Exception):
    """An account with that email already exists."""


@dataclass(frozen=True)
class User:
    id: int
    email: str
    created_at: datetime


def normalise_email(email: str) -> str:
    return email.strip().lower()


def _user(row: DictRow) -> User:
    return User(row["id"], row["email"], datetime.fromisoformat(row["created_at"]))


class UserStore:
    def __init__(self, pool: ConnectionPool[DictRow]) -> None:
        self._pool = pool

    def create(self, email: str, password_hash: str, *, now: datetime | None = None) -> User:
        """Adds an account; raises EmailTaken if the email is already registered."""
        stamp = (now or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="microseconds")
        with self._pool.connection() as connection:
            row = connection.execute(
                "INSERT INTO users (email, password_hash, created_at) VALUES (%s, %s, %s)"
                " ON CONFLICT (email) DO NOTHING RETURNING id, email, created_at",
                (normalise_email(email), password_hash, stamp),
            ).fetchone()
        if row is None:
            raise EmailTaken
        return _user(row)

    def credentials(self, email: str) -> tuple[User, str] | None:
        """The account and its password hash for a login attempt, if the email is known."""
        with self._pool.connection() as connection:
            row = connection.execute(
                "SELECT id, email, created_at, password_hash FROM users WHERE email = %s",
                (normalise_email(email),),
            ).fetchone()
        return None if row is None else (_user(row), row["password_hash"])

    def get(self, user_id: int) -> User | None:
        with self._pool.connection() as connection:
            row = connection.execute(
                "SELECT id, email, created_at FROM users WHERE id = %s", (user_id,)
            ).fetchone()
        return None if row is None else _user(row)
