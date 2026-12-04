"""Password hashing with bcrypt (the library directly, no wrapper)."""

from functools import lru_cache

import bcrypt

MIN_PASSWORD_LENGTH = 10
# bcrypt only reads the first 72 bytes. Longer passwords are refused at signup rather than
# silently truncated, so a password always means exactly what the user typed.
MAX_PASSWORD_BYTES = 72


def password_fits(password: str) -> bool:
    return len(password.encode("utf-8")) <= MAX_PASSWORD_BYTES


def hash_password(password: str, rounds: int) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    if not password_fits(password):
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:  # a malformed stored hash must read as "wrong password", not a 500
        return False


@lru_cache
def _decoy_hash(rounds: int) -> str:
    return hash_password("decoy-password-never-matches", rounds)


def spend_hashing_time(password: str, rounds: int) -> None:
    """Burns one verification's worth of time, for logins naming an unknown email.

    Without it, "no such account" answers measurably faster than "wrong password" and the
    difference tells an attacker which emails are registered.
    """
    verify_password(password, _decoy_hash(rounds))
