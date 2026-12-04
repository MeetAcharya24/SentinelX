"""Route dependencies that turn the session cookie into a logged-in user."""

from typing import Annotated

from fastapi import Depends, Request

from app.auth.store import User, UserStore
from app.auth.tokens import COOKIE_NAME, InvalidSession, read_token
from app.core.config import Settings, get_settings
from app.core.db import get_pool
from app.core.errors import AppError

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def user_store(settings: Settings) -> UserStore:
    return UserStore(get_pool(settings.database_url))


def _refuse_foreign_origin(request: Request, settings: Settings) -> None:
    """Blocks cross-site request forgery on state-changing requests.

    The session cookie is sent on cross-site requests in production (`SameSite=None`, because
    the site and the API live on different origins), so a page on another site could make a
    logged-in visitor's browser POST or PATCH here. Browsers always send `Origin` on those
    requests, so one that is not on the allow-list is refused. A request with no `Origin` at
    all did not come from a browser page and has no one's cookie to abuse.
    """
    if request.method in SAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if origin is not None and origin not in settings.cors_origin_list:
        raise AppError(
            "forbidden_origin", "This request came from an origin that is not allowed.", 403
        )


def current_user_optional(
    request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> User | None:
    """The logged-in user, or None for a visitor with no valid session."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        user_id = read_token(token, settings.jwt_secret.get_secret_value())  # type: ignore[union-attr]
    except InvalidSession:
        return None
    return user_store(settings).get(user_id)


def require_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[User | None, Depends(current_user_optional)],
) -> User:
    """Route dependency: refuses with 401 unless the request carries a valid session."""
    _refuse_foreign_origin(request, settings)
    if user is None:
        raise AppError(
            "not_authenticated", "Log in to do this. Browsing stays open without an account.", 401
        )
    return user


def require_uploader(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[User, Depends(require_user)],
) -> User:
    """`require_user` plus the per-user hourly cap on uploads that create stored alerts."""
    limiter = request.app.state.upload_limiter
    if limiter is not None:
        wait = limiter.blocked_for(user.id)
        if wait is not None:
            raise AppError(
                "upload_limit_reached",
                f"Upload limit reached ({settings.uploads_per_user_per_hour} per hour). "
                f"Try again in about {max(1, wait // 60)} minute(s).",
                429,
            )
        limiter.record(user.id)
    return user
