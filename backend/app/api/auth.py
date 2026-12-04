"""Signup, login, logout and "who am I": the account endpoints."""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.auth.dependencies import current_user_optional, user_store
from app.auth.passwords import (
    MAX_PASSWORD_BYTES,
    MIN_PASSWORD_LENGTH,
    hash_password,
    password_fits,
    spend_hashing_time,
    verify_password,
)
from app.auth.store import EmailTaken, User
from app.auth.tokens import COOKIE_NAME, issue_token
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.ratelimit import client_address
from app.core.responses import Envelope, ok

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

LOGIN_PAUSE_SECONDS = 15 * 60
# One message for an unknown email and a wrong password, so the answer never says which.
BAD_CREDENTIALS = "That email and password do not match an account."


class UserOut(BaseModel):
    id: int
    email: str
    created_at: str


def _user_out(user: User) -> UserOut:
    return UserOut(id=user.id, email=user.email, created_at=user.created_at.isoformat())


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: Annotated[EmailStr, Field(max_length=254)]
    password: Annotated[str, Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_BYTES)]

    @field_validator("password")
    @classmethod
    def _fits_bcrypt(cls, value: str) -> str:
        if not password_fits(value):
            raise ValueError(f"the password must be at most {MAX_PASSWORD_BYTES} bytes")
        return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: Annotated[EmailStr, Field(max_length=254)]
    password: Annotated[str, Field(min_length=1, max_length=1024)]


def _start_session(response: Response, user: User, settings: Settings) -> None:
    ttl = timedelta(days=settings.session_ttl_days)
    token = issue_token(user.id, settings.jwt_secret.get_secret_value(), ttl)  # type: ignore[union-attr]
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=int(ttl.total_seconds()),
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


@router.post("/signup", status_code=201)
async def signup(
    body: SignupRequest,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Envelope[UserOut]:
    """Creates an account and logs it in. Self-serve: no email is sent or verified."""
    password_hash = await run_in_threadpool(hash_password, body.password, settings.bcrypt_rounds)
    try:
        user = await run_in_threadpool(user_store(settings).create, body.email, password_hash)
    except EmailTaken as error:
        raise AppError(
            "email_taken", "An account with that email already exists.", status_code=409
        ) from error
    _start_session(response, user, settings)
    return ok(_user_out(user))


@router.post("/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Envelope[UserOut]:
    """Checks the password and starts a session. Repeated failures pause that login."""
    throttle = request.app.state.login_throttle
    key = (
        client_address(request.scope, settings.trust_proxy_headers),
        body.email.strip().lower(),
    )
    wait = throttle.blocked_for(key)
    if wait is not None:
        raise AppError(
            "too_many_attempts",
            f"Too many failed logins. Try again in about {max(1, wait // 60)} minute(s).",
            status_code=429,
        )
    found = await run_in_threadpool(user_store(settings).credentials, body.email)
    if found is None:
        await run_in_threadpool(spend_hashing_time, body.password, settings.bcrypt_rounds)
    elif await run_in_threadpool(verify_password, body.password, found[1]):
        throttle.clear(key)
        _start_session(response, found[0], settings)
        return ok(_user_out(found[0]))
    throttle.record(key)
    raise AppError("invalid_credentials", BAD_CREDENTIALS, status_code=401)


@router.post("/logout")
def logout(
    response: Response, settings: Annotated[Settings, Depends(get_settings)]
) -> Envelope[dict]:
    """Clears the browser's cookie. Tokens are not revoked server-side; see THREAT_MODEL.md."""
    response.delete_cookie(
        COOKIE_NAME,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )
    return ok({"logged_out": True})


@router.get("/me")
def me(user: Annotated[User | None, Depends(current_user_optional)]) -> Envelope[UserOut | None]:
    """The logged-in account, or `null` for a visitor (not an error: browsing is public)."""
    return ok(None if user is None else _user_out(user))
