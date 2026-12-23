"""Environment-driven application settings."""

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = REPO_ROOT / "backend"

MIN_JWT_SECRET_LENGTH = 32

LogLevel = Literal["debug", "info", "warning", "error", "critical"]


class Settings(BaseSettings):
    """Settings loaded from the process environment, then `.env` files.

    Every optional integration defaults to "not configured" so the core
    product runs without any API key.
    """

    model_config = SettingsConfigDict(
        env_file=(REPO_ROOT / ".env", BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        # A rejected secret (a mistyped key or token) must not be printed in the startup error.
        hide_input_in_errors=True,
    )

    app_env: Literal["development", "test", "production"] = "development"
    # A Postgres connection string (Neon in dev/production; a local Postgres in tests).
    database_url: str = "postgresql://postgres:postgres@localhost:5432/sentinelx"
    log_level: LogLevel = "info"
    cors_origins: str = "http://localhost:3000"
    # Largest request body accepted; scoring 100 flows needs about 70 KB.
    max_request_bytes: int = Field(default=1_048_576, gt=0)
    # Per-client request limit (token bucket, per instance): sustained requests per minute and
    # burst size. 0 per minute turns it off. POSTs cost five tokens, reads one.
    rate_limit_per_minute: int = Field(default=120, ge=0)
    rate_limit_burst: int = Field(default=40, ge=1)
    # Behind a trusted reverse proxy, key clients by the last X-Forwarded-For entry.
    trust_proxy_headers: bool = False
    # Downloaded datasets live here; the folder is never committed.
    data_dir: Path = REPO_ROOT / "data"
    # The trained network detector is saved here; the folder is never committed.
    model_dir: Path = BACKEND_ROOT / "artifacts" / "network"
    # The trained phishing classifier is saved here; the folder is never committed.
    phishing_model_dir: Path = BACKEND_ROOT / "artifacts" / "phishing"

    # Optional known-bad lists (bad_ips.txt, bad_domains.txt); defaults to <data_dir>/blocklists.
    blocklist_dir: Path | None = None

    llm_provider: str = "groq"
    groq_api_key: SecretStr | None = None
    # Hosted analyst model; see DECISIONS.md for why this one.
    groq_model: str = "openai/gpt-oss-120b"
    # Local ceiling on hosted analyst calls, kept well inside Groq's free-tier limits.
    analyst_calls_per_minute: int = Field(default=3, ge=1)
    analyst_calls_per_day: int = Field(default=50, ge=1)
    # Free Auth-Key from auth.abuse.ch for the ThreatFox feed; Feodo Tracker needs none.
    threatfox_api_key: SecretStr | None = None
    # Run one threat-intelligence refresh in the background when the server starts. For hosts with
    # no scheduler and no kept disk (the free demo); the refresh still honours its own schedule.
    startup_intel_refresh: bool = False
    # Signs session tokens. Required in production; elsewhere an unset value becomes a random
    # per-process secret, so local sessions simply end when the server restarts.
    jwt_secret: SecretStr | None = None
    # How long a login lasts. There is no refresh: when it runs out the user logs in again.
    session_ttl_days: int = Field(default=14, ge=1, le=90)
    # bcrypt work factor (each +1 doubles the cost); tests lower it, production keeps 12.
    bcrypt_rounds: int = Field(default=12, ge=4, le=15)
    # Log, email and flow uploads one signed-in user may make per hour; 0 turns the cap off.
    uploads_per_user_per_hour: int = Field(default=20, ge=0)
    # Questions to the workspace analyst per account per hour (0 turns the cap off).
    analyst_chat_per_user_per_hour: int = Field(default=30, ge=0)
    # Wrong passwords tolerated per (address, email) before logins pause for 15 minutes.
    login_failures_before_pause: int = Field(default=5, ge=1)

    @field_validator("groq_api_key", "threatfox_api_key", "jwt_secret", mode="before")
    @classmethod
    def _blank_secret_is_unset(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("jwt_secret")
    @classmethod
    def _jwt_secret_is_long_enough(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < MIN_JWT_SECRET_LENGTH:
            raise ValueError(f"JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters")
        return value

    @model_validator(mode="after")
    def _session_secret_is_present(self) -> "Settings":
        if self.jwt_secret is None:
            if self.app_env == "production":
                raise ValueError("JWT_SECRET must be set when APP_ENV is production")
            self.jwt_secret = SecretStr(secrets.token_urlsafe(48))
        return self

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalise_log_level(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

    @field_validator("database_url")
    @classmethod
    def _database_url_is_postgres(cls, value: str) -> str:
        if not value.startswith(("postgresql://", "postgres://")):
            raise ValueError("DATABASE_URL must be a postgresql:// connection string")
        return value

    @property
    def cookie_secure(self) -> bool:
        """The session cookie travels only over HTTPS in production (plain HTTP locally)."""
        return self.app_env == "production"

    @property
    def cookie_samesite(self) -> Literal["lax", "none"]:
        """Production serves the site and the API from different origins, which needs
        `none`; locally both are on localhost, so `lax` is enough and stricter."""
        return "none" if self.app_env == "production" else "lax"

    @property
    def blocklist_path(self) -> Path:
        return self.blocklist_dir or self.data_dir / "blocklists"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def llm_configured(self) -> bool:
        return self.llm_provider == "groq" and self.groq_api_key is not None

    @property
    def threatfox_configured(self) -> bool:
        return self.threatfox_api_key is not None


@lru_cache
def get_settings() -> Settings:
    return Settings()
