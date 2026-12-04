"""Signed session tokens (JWT, HS256) carried in an httpOnly cookie."""

from datetime import UTC, datetime, timedelta

import jwt

ALGORITHM = "HS256"
COOKIE_NAME = "sentinelx_session"


class InvalidSession(Exception):
    """The token is missing a claim, malformed, forged, expired or from the future."""


def issue_token(user_id: int, secret: str, ttl: timedelta, now: datetime | None = None) -> str:
    issued = now or datetime.now(UTC)
    claims = {"sub": str(user_id), "iat": issued, "exp": issued + ttl}
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def read_token(token: str, secret: str) -> int:
    """Returns the user id the token was issued for, or raises InvalidSession.

    Only HS256 is accepted (so an `alg: none` or key-confusion token is refused) and
    `exp`, `iat` and `sub` must all be present.
    """
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "iat", "sub"]},
        )
        return int(claims["sub"])
    except (jwt.PyJWTError, ValueError, TypeError) as error:
        raise InvalidSession from error
