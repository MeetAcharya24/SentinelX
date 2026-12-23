"""Accounts and sessions: signup, login, tokens, and which routes need a login."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.auth.passwords import hash_password, verify_password
from app.auth.tokens import COOKIE_NAME, issue_token
from app.core.config import Settings
from app.core.db import get_pool
from app.core.windowlimit import WindowLimiter
from app.main import create_app
from app.storage.alerts import AlertStore
from tests.conftest import TEST_EMAIL, TEST_JWT_SECRET, TEST_PASSWORD, log_in
from tests.test_alert_workflow import _candidate

MakeSettings = Callable[..., Settings]

SIGNUP = "/api/v1/auth/signup"
LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"


@pytest.fixture
def settings(make_settings: MakeSettings) -> Settings:
    # The request limiter is off: these tests send many POSTs in a row on purpose.
    return make_settings(rate_limit_per_minute=0)


@pytest.fixture
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))


def _signup(client: TestClient, email: str = TEST_EMAIL, password: str = TEST_PASSWORD):
    return client.post(SIGNUP, json={"email": email, "password": password})


def _login(client: TestClient, email: str = TEST_EMAIL, password: str = TEST_PASSWORD):
    return client.post(LOGIN, json={"email": email, "password": password})


def _secret() -> str:
    return TEST_JWT_SECRET


# --- signup -----------------------------------------------------------------


def test_signup_creates_an_account_and_starts_a_session(client: TestClient) -> None:
    response = _signup(client, email="  Analyst@Example.COM ")

    assert response.status_code == 201
    data = response.json()["data"]
    assert data["email"] == "analyst@example.com"  # one canonical spelling per person
    assert "password" not in str(response.json())
    assert client.get(ME).json()["data"]["email"] == "analyst@example.com"


def test_the_session_cookie_is_httponly_and_scoped(client: TestClient) -> None:
    cookie = _signup(client).headers["set-cookie"].lower()

    assert cookie.startswith(f"{COOKIE_NAME}=")
    assert "httponly" in cookie
    assert "samesite=lax" in cookie  # local development: same site, so the stricter value
    assert "path=/" in cookie
    assert "max-age=1209600" in cookie  # 14 days


def test_production_cookies_are_secure_and_cross_site(make_settings: MakeSettings) -> None:
    settings = make_settings(app_env="production", rate_limit_per_minute=0)
    client = TestClient(create_app(settings), base_url="https://testserver")

    cookie = _signup(client).headers["set-cookie"].lower()

    assert "secure" in cookie
    assert "samesite=none" in cookie
    assert "httponly" in cookie


def test_the_password_is_stored_as_a_bcrypt_hash_never_in_plain_text(
    client: TestClient, settings: Settings
) -> None:
    _signup(client)

    with get_pool(settings.database_url).connection() as connection:
        stored = connection.execute("SELECT password_hash FROM users").fetchone()["password_hash"]
    assert TEST_PASSWORD not in stored
    assert stored.startswith("$2b$04$")  # the cheap test cost, not the production one
    assert verify_password(TEST_PASSWORD, stored)


def test_production_hashing_uses_cost_twelve() -> None:
    assert hash_password("a long enough password", 12).startswith("$2b$12$")


def test_two_accounts_with_the_same_password_get_different_hashes(client: TestClient) -> None:
    first = hash_password(TEST_PASSWORD, 4)
    second = hash_password(TEST_PASSWORD, 4)

    assert first != second  # salted
    assert verify_password(TEST_PASSWORD, first) and verify_password(TEST_PASSWORD, second)


def test_signup_with_a_taken_email_is_refused_whatever_the_case(client: TestClient) -> None:
    _signup(client, email="dup@example.com")

    response = _signup(TestClient(client.app), email="DUP@example.com")

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "email_taken"


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("not-an-email", TEST_PASSWORD),
        ("a@example.com", "short"),  # under ten characters
        ("a@example.com", "é" * 37),  # 74 bytes: bcrypt would silently ignore the tail
        ("a@example.com", ""),
    ],
)
def test_signup_rejects_bad_input_without_creating_an_account(
    client: TestClient, email: str, password: str
) -> None:
    response = _signup(client, email=email, password=password)

    assert response.status_code == 422
    assert client.get(ME).json()["data"] is None


def test_a_password_of_exactly_seventy_two_bytes_is_accepted(client: TestClient) -> None:
    assert _signup(client, password="é" * 36).status_code == 201  # 36 x 2 bytes


def test_signup_refuses_unknown_fields(client: TestClient) -> None:
    response = client.post(
        SIGNUP, json={"email": TEST_EMAIL, "password": TEST_PASSWORD, "is_admin": True}
    )

    assert response.status_code == 422


# --- login ------------------------------------------------------------------


def test_login_with_the_right_password_starts_a_session(client: TestClient) -> None:
    _signup(client)
    fresh = TestClient(client.app)

    response = _login(fresh)

    assert response.status_code == 200
    assert response.json()["data"]["email"] == TEST_EMAIL
    assert COOKIE_NAME in response.headers["set-cookie"]
    assert fresh.get(ME).json()["data"]["email"] == TEST_EMAIL


def test_login_is_not_case_sensitive_about_the_email(client: TestClient) -> None:
    _signup(client, email="mixed@example.com")

    assert _login(TestClient(client.app), email="MIXED@Example.com").status_code == 200


def test_login_with_the_wrong_password_is_refused_and_sets_no_cookie(client: TestClient) -> None:
    _signup(client)
    fresh = TestClient(client.app)

    response = _login(fresh, password="not the password")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"
    assert "set-cookie" not in response.headers
    assert fresh.get(ME).json()["data"] is None


def test_an_unknown_email_and_a_wrong_password_look_the_same(client: TestClient) -> None:
    _signup(client)
    fresh = TestClient(client.app)

    wrong = _login(fresh, password="not the password")
    unknown = _login(fresh, email="nobody@example.com")

    assert (unknown.status_code, unknown.json()["error"]) == (
        wrong.status_code,
        wrong.json()["error"],
    )


def test_repeated_wrong_passwords_pause_that_login_even_for_the_right_one(
    make_settings: MakeSettings,
) -> None:
    settings = make_settings(rate_limit_per_minute=0, login_failures_before_pause=3)
    client = TestClient(create_app(settings))
    _signup(client)
    fresh = TestClient(client.app)

    for _ in range(3):
        assert _login(fresh, password="wrong password!").status_code == 401
    paused = _login(fresh)  # the correct password

    assert paused.status_code == 429
    assert paused.json()["error"]["code"] == "too_many_attempts"
    assert _login(fresh, email="someone@else.example", password="x").status_code == 401


def test_a_successful_login_resets_the_failure_count(make_settings: MakeSettings) -> None:
    settings = make_settings(rate_limit_per_minute=0, login_failures_before_pause=3)
    client = TestClient(create_app(settings))
    _signup(client)
    fresh = TestClient(client.app)

    for _ in range(2):
        _login(fresh, password="wrong password!")
    assert _login(fresh).status_code == 200
    for _ in range(2):
        _login(fresh, password="wrong password!")

    assert _login(fresh).status_code == 200  # two failures since the reset, not four


def test_logout_ends_the_session(client: TestClient) -> None:
    _signup(client)
    assert client.get(ME).json()["data"] is not None

    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 200
    assert client.get(ME).json()["data"] is None


# --- tokens -----------------------------------------------------------------


def _alert_note_request(client: TestClient):
    return client.patch("/api/v1/alerts/1", json={"note": "n"})


def test_an_expired_token_is_refused(client: TestClient, settings: Settings) -> None:
    user = log_in(client, settings)
    long_ago = datetime.now(UTC) - timedelta(days=30)
    client.cookies.set(COOKIE_NAME, issue_token(user.id, _secret(), timedelta(days=14), long_ago))

    refused = _alert_note_request(client)

    assert refused.status_code == 401
    assert refused.json()["error"]["code"] == "not_authenticated"
    assert client.get(ME).json()["data"] is None


def test_a_token_expiring_in_the_future_still_works(client: TestClient, settings: Settings) -> None:
    log_in(client, settings)

    assert _alert_note_request(client).status_code == 404  # past the gate: no such alert


def test_a_token_signed_with_another_secret_is_refused(
    client: TestClient, settings: Settings
) -> None:
    user = log_in(client, settings)
    client.cookies.set(COOKIE_NAME, issue_token(user.id, "z" * 40, timedelta(days=1)))

    assert _alert_note_request(client).status_code == 401


def test_an_unsigned_token_is_refused(client: TestClient, settings: Settings) -> None:
    user = log_in(client, settings)
    now = datetime.now(UTC)
    claims = {"sub": str(user.id), "iat": now, "exp": now + timedelta(days=1)}
    client.cookies.set(COOKIE_NAME, jwt.encode(claims, None, algorithm="none"))

    assert _alert_note_request(client).status_code == 401


def test_a_token_missing_its_expiry_is_refused(client: TestClient, settings: Settings) -> None:
    user = log_in(client, settings)
    claims = {"sub": str(user.id), "iat": datetime.now(UTC)}
    client.cookies.set(COOKIE_NAME, jwt.encode(claims, _secret(), algorithm="HS256"))

    assert _alert_note_request(client).status_code == 401


def test_a_token_for_an_account_that_does_not_exist_is_refused(client: TestClient) -> None:
    client.cookies.set(COOKIE_NAME, issue_token(987654, _secret(), timedelta(days=1)))

    assert _alert_note_request(client).status_code == 401


def test_garbage_in_the_cookie_is_just_a_visitor(client: TestClient) -> None:
    client.cookies.set(COOKIE_NAME, "not.a.token")

    assert client.get(ME).json() == {"success": True, "data": None, "error": None}


# --- which routes need a login ----------------------------------------------

# (method, path, request options) for every route that writes or spends quota. The requests
# are minimal on purpose: past the gate they fail validation or find nothing, which is all
# these tests need to see.
PROTECTED = [
    ("POST", "/api/v1/analyze/network", {"json": {"flows": []}}),
    ("POST", "/api/v1/analyze/logs", {"content": b"x", "headers": {"content-type": "text/csv"}}),
    (
        "POST",
        "/api/v1/analyze/phishing",
        {"content": b"x", "headers": {"content-type": "text/plain"}},
    ),
    ("PATCH", "/api/v1/alerts/1", {"json": {"note": "n"}}),
    ("POST", "/api/v1/alerts/1/analysis/refresh", {}),
    ("POST", "/api/v1/analyst/chat", {"json": {"question": "What is open?"}}),
]

# Routes that stay open to visitors: stateless, nothing stored, and rate limited. Each is a
# deliberate decision recorded in THREAT_MODEL.md.
OPEN_POSTS = {
    ("POST", "/api/v1/network/score"),
    ("POST", "/api/v1/phishing/classify"),
    ("POST", "/api/v1/logs/validate"),
}


@pytest.mark.parametrize(("method", "path", "options"), PROTECTED)
def test_a_protected_route_refuses_a_visitor_with_no_session(
    client: TestClient, method: str, path: str, options: dict
) -> None:
    response = client.request(method, path, **options)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


@pytest.mark.parametrize(("method", "path", "options"), PROTECTED)
def test_a_protected_route_lets_a_logged_in_user_through_the_gate(
    client: TestClient, settings: Settings, method: str, path: str, options: dict
) -> None:
    log_in(client, settings)

    response = client.request(method, path, **options)

    assert response.status_code not in (401, 403)


def test_every_state_changing_route_is_either_protected_or_deliberately_open() -> None:
    app = create_app(Settings(_env_file=None, app_env="test", jwt_secret=_secret()))
    known = {(method, path) for method, path, _ in PROTECTED} | OPEN_POSTS
    auth = {
        ("POST", "/api/v1/auth/signup"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/logout"),
    }
    seen = set()
    for path, operations in app.openapi()["paths"].items():
        for method in operations:
            if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
                # Path parameters differ from the sample ids above; compare by shape.
                seen.add((method.upper(), path.replace("{alert_id}", "1")))

    assert seen - auth == known


def test_browsing_stays_open_without_an_account(client: TestClient) -> None:
    assert client.get("/api/v1/alerts").status_code == 200
    assert client.get("/api/v1/alerts/1").status_code == 404  # not found, not "log in"
    assert client.get("/health").status_code == 200


# --- cross-site request forgery ---------------------------------------------


def test_a_state_change_from_another_origin_is_refused_even_with_a_valid_session(
    client: TestClient, settings: Settings
) -> None:
    log_in(client, settings)

    response = client.patch(
        "/api/v1/alerts/1", json={"note": "n"}, headers={"Origin": "https://evil.example"}
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden_origin"


def test_a_state_change_from_the_allowed_origin_goes_through(
    client: TestClient, settings: Settings
) -> None:
    log_in(client, settings)

    response = client.patch(
        "/api/v1/alerts/1", json={"note": "n"}, headers={"Origin": "http://localhost:3000"}
    )

    assert response.status_code == 404  # past the origin check and the gate


def test_the_null_origin_of_a_sandboxed_page_is_refused(
    client: TestClient, settings: Settings
) -> None:
    log_in(client, settings)

    response = client.patch("/api/v1/alerts/1", json={"note": "n"}, headers={"Origin": "null"})

    assert response.status_code == 403


def test_cors_allows_credentials_only_for_the_listed_origin(client: TestClient) -> None:
    allowed = client.get("/health", headers={"Origin": "http://localhost:3000"})
    other = client.get("/health", headers={"Origin": "https://evil.example"})

    assert allowed.headers["access-control-allow-credentials"] == "true"
    assert allowed.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert "access-control-allow-origin" not in other.headers


# --- attribution ------------------------------------------------------------


def _stored_alert(settings: Settings, uploader_id: int | None):
    store = AlertStore(get_pool(settings.database_url))
    (alert,) = store.add_many([_candidate()], demo=False, created_by_user_id=uploader_id)
    return alert


def test_notes_and_status_changes_record_who_made_them(
    client: TestClient, settings: Settings
) -> None:
    ana = log_in(client, settings, "ana@example.com")
    alert = _stored_alert(settings, ana.id)
    bo_client = TestClient(client.app)
    log_in(bo_client, settings, "bo@example.com")

    client.patch(f"/api/v1/alerts/{alert.id}", json={"note": "Looks like a scanner."})
    bo_client.patch(f"/api/v1/alerts/{alert.id}", json={"status": "acknowledged", "note": "On it."})
    detail = bo_client.get(f"/api/v1/alerts/{alert.id}").json()["data"]

    assert detail["created_by"] == "ana@example.com"
    assert [(n["text"], n["author"]) for n in detail["notes"]] == [
        ("Looks like a scanner.", "ana@example.com"),
        ("On it.", "bo@example.com"),
    ]
    assert [(h["status"], h["changed_by"]) for h in detail["status_history"]] == [
        ("open", "ana@example.com"),
        ("acknowledged", "bo@example.com"),
    ]


def test_public_visitors_see_that_a_person_acted_but_not_their_email(
    client: TestClient, settings: Settings
) -> None:
    ana = log_in(client, settings, "ana@example.com")
    alert = _stored_alert(settings, ana.id)
    client.patch(f"/api/v1/alerts/{alert.id}", json={"status": "resolved", "note": "Done."})

    visitor = TestClient(client.app)
    detail = visitor.get(f"/api/v1/alerts/{alert.id}").json()["data"]
    listing = visitor.get("/api/v1/alerts").json()["data"]["alerts"][0]

    assert detail["created_by"] == "a signed-in user"
    assert detail["notes"][0]["author"] == "a signed-in user"
    assert detail["status_history"][-1]["changed_by"] == "a signed-in user"
    assert "ana@example.com" not in str(detail) + str(listing)


def test_seeded_alerts_have_no_uploader(client: TestClient, settings: Settings) -> None:
    alert = _stored_alert(settings, None)

    detail = client.get(f"/api/v1/alerts/{alert.id}").json()["data"]

    assert detail["created_by"] is None
    assert detail["status_history"][0]["changed_by"] is None


# --- per-user upload cap ----------------------------------------------------


def test_each_user_has_their_own_hourly_upload_cap(make_settings: MakeSettings) -> None:
    settings = make_settings(rate_limit_per_minute=0, uploads_per_user_per_hour=2)
    first = TestClient(create_app(settings))
    log_in(first, settings, "one@example.com")
    second = TestClient(first.app)
    log_in(second, settings, "two@example.com")
    upload = {"content": b"x", "headers": {"content-type": "text/csv"}}

    codes = [first.post("/api/v1/analyze/logs", **upload).status_code for _ in range(3)]
    other = second.post("/api/v1/analyze/logs", **upload)

    assert 429 not in codes[:2] and codes[2] == 429
    assert first.post("/api/v1/analyze/logs", **upload).json()["error"]["code"] == (
        "upload_limit_reached"
    )
    assert other.status_code != 429


def test_the_upload_cap_does_not_apply_to_notes_or_status_changes(
    make_settings: MakeSettings,
) -> None:
    settings = make_settings(rate_limit_per_minute=0, uploads_per_user_per_hour=1)
    client = TestClient(create_app(settings))
    log_in(client, settings)

    codes = {client.patch("/api/v1/alerts/1", json={"note": "n"}).status_code for _ in range(3)}

    assert codes == {404}


# --- settings and helpers ---------------------------------------------------


def test_production_refuses_to_start_without_a_session_secret() -> None:
    with pytest.raises(ValidationError, match="JWT_SECRET"):
        Settings(_env_file=None, app_env="production", jwt_secret=None)


def test_a_short_session_secret_is_refused() -> None:
    with pytest.raises(ValidationError, match="at least 32"):
        Settings(_env_file=None, app_env="test", jwt_secret="too-short")


def test_outside_production_a_missing_secret_becomes_a_random_one() -> None:
    first = Settings(_env_file=None, app_env="development", jwt_secret=None)
    second = Settings(_env_file=None, app_env="development", jwt_secret=None)

    assert len(first.jwt_secret.get_secret_value()) >= 32
    assert first.jwt_secret.get_secret_value() != second.jwt_secret.get_secret_value()


def test_the_secret_never_appears_in_the_settings_repr() -> None:
    settings = Settings(_env_file=None, app_env="test", jwt_secret=_secret())

    assert _secret() not in repr(settings)


def test_a_window_limiter_blocks_at_the_limit_and_frees_up_later() -> None:
    now = [0.0]
    limiter = WindowLimiter(2, 60, clock=lambda: now[0])

    assert limiter.blocked_for("k") is None
    limiter.record("k")
    limiter.record("k")
    assert limiter.blocked_for("k") == 60
    now[0] = 59
    assert limiter.blocked_for("k") == 1
    now[0] = 61
    assert limiter.blocked_for("k") is None
    assert limiter.blocked_for("other") is None


def test_clearing_a_key_forgets_its_failures() -> None:
    limiter = WindowLimiter(1, 60)
    limiter.record("k")
    assert limiter.blocked_for("k") is not None

    limiter.clear("k")

    assert limiter.blocked_for("k") is None
