"""The workspace analyst: snapshot, grounding, built-in answers, hosted path and the API.

The hosted provider is reached only through the fake transport from the per-alert tests.
"""

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from app.analyst.grounding import GroundingError
from app.analyst.posture import (
    ChatContent,
    PostureSnapshot,
    Statement,
    build_snapshot,
    validate_chat,
)
from app.analyst.posture_builtin import CAPABILITY, builtin_answer
from app.analyst.service import AnalystService
from app.core.config import Settings
from app.core.db import get_pool
from app.detection.alerts import (
    AlertCandidate,
    AlertCategory,
    AlertSeverity,
    Evidence,
    EvidenceKind,
)
from app.main import create_app
from app.storage.alerts import AlertStore
from tests.conftest import log_in
from tests.test_analyst import FakeGroq

MakeSettings = Callable[..., Settings]
RULE = (Evidence(EvidenceKind.RULE_MATCH, "rule", "A rule matched.", None),)


def _candidate(severity: AlertSeverity, source: str, title: str) -> AlertCandidate:
    return AlertCandidate(severity, 80, AlertCategory.BRUTE_FORCE, source, None, title, RULE)


@pytest.fixture
def seeded(make_settings: MakeSettings) -> tuple[Settings, AlertStore, list[int]]:
    settings = make_settings()
    store = AlertStore(get_pool(settings.database_url))
    stored = store.add_many(
        [
            _candidate(AlertSeverity.CRITICAL, "198.51.100.7", "Burst of failed logins"),
            _candidate(AlertSeverity.HIGH, "203.0.113.45", "Repeated logins at night"),
            _candidate(AlertSeverity.LOW, "10.0.0.5", "Odd change"),
        ],
        demo=False,
    )
    ids = [alert.id for alert in stored]
    store.update(ids[2], status="resolved")
    return settings, store, ids


def test_snapshot_counts_every_alert_and_lists_open_ones_most_severe_first(seeded) -> None:
    _, store, ids = seeded

    snapshot = build_snapshot(store)

    m = snapshot.metrics
    assert m["metric:total"] == 3
    assert (m["metric:severity:critical"], m["metric:severity:high"], m["metric:severity:low"]) == (
        1,
        1,
        1,
    )
    assert (m["metric:status:open"], m["metric:status:resolved"]) == (2, 1)
    assert (m["metric:open_severity:critical"], m["metric:open_severity:low"]) == (1, 0)
    assert m["metric:category:brute_force"] == 3 and m["metric:category:phishing"] == 0
    assert [a.id for a in snapshot.open_by_priority] == [ids[0], ids[1]]
    assert {a.cite for a in snapshot.recent_high} == {f"alert:{ids[0]}", f"alert:{ids[1]}"}


def _statement(text: str, *cites: str) -> Statement:
    return Statement(text=text, cites=list(cites))


def test_grounding_rejects_unknown_cites_foreign_addresses_and_action_claims(seeded) -> None:
    _, store, ids = seeded
    snapshot = build_snapshot(store)
    good = ChatContent(
        answer=[_statement("Two alerts are open, including 198.51.100.7.", "metric:status:open")],
        not_in_data=[],
        suggested_steps=[],
    )
    validate_chat(good, snapshot)

    for bad in (
        _statement("There are 3 alerts.", "metric:imaginary"),
        _statement("ALT-9999 is open.", "alert:9999"),
        _statement("Traffic from 192.0.2.99 is open.", "metric:status:open"),
        _statement("Traffic to evil.example is open.", "metric:status:open"),
        _statement("I have blocked 198.51.100.7.", f"alert:{ids[0]}"),
    ):
        with pytest.raises(GroundingError):
            validate_chat(ChatContent(answer=[bad], not_in_data=[], suggested_steps=[]), snapshot)


@pytest.mark.parametrize(
    ("question", "expect"),
    [
        ("What's my current alert posture?", "There are 3 stored alerts: 2 open, 1 resolved."),
        ("Summarize what's open right now", "2 alerts are open: 1 critical, 1 high."),
        ("What should I prioritize?", "Open alerts, most severe first"),
    ],
)
def test_builtin_answers_the_three_core_questions_from_the_snapshot(
    seeded, question: str, expect: str
) -> None:
    _, store, _ = seeded
    snapshot = build_snapshot(store)

    content = builtin_answer(question, snapshot)

    validate_chat(content, snapshot)
    assert any(expect in item.text for item in content.answer)
    assert content.not_in_data == []


def test_builtin_prioritises_the_critical_open_alert_and_cites_it(seeded) -> None:
    _, store, ids = seeded

    content = builtin_answer("What should I look at first?", build_snapshot(store))

    assert content.suggested_steps[0].cites == [f"alert:{ids[0]}"]
    assert f"ALT-{ids[0]:04d}" in content.suggested_steps[0].text


def test_builtin_says_when_a_question_is_outside_the_data(seeded) -> None:
    _, store, _ = seeded

    content = builtin_answer("Who is behind the attacks on our CEO?", build_snapshot(store))

    assert content.not_in_data == [CAPABILITY]
    assert content.answer  # still offers the overview it can back


def test_an_empty_workspace_is_answered_honestly(make_settings: MakeSettings) -> None:
    store = AlertStore(get_pool(make_settings().database_url))
    snapshot = PostureSnapshot(
        metrics=build_snapshot(store).metrics, recent_high=[], open_by_priority=[]
    )
    snapshot.metrics.update({k: 0 for k in snapshot.metrics})

    content = builtin_answer("what should I prioritize?", snapshot)

    validate_chat(content, snapshot)
    assert any("nothing is waiting" in item.text for item in content.answer)


def _hosted(cite: str, text: str = "Two alerts are open.") -> dict[str, object]:
    return {
        "answer": [{"text": text, "cites": [cite]}],
        "not_in_data": ["The stored alerts do not include raw logs."],
        "suggested_steps": [],
    }


def test_the_hosted_answer_is_used_when_grounded_and_reuses_the_alert_client(
    seeded, make_settings: MakeSettings
) -> None:
    _, store, _ = seeded
    transport = FakeGroq(_hosted("metric:status:open"))
    service = AnalystService(make_settings(groq_api_key="sk-test"), transport=transport)

    reply = service.answer("Summarise what is open", [("user", "hi")], build_snapshot(store))

    assert (reply.mode, reply.fallback_reason) == ("llm", None)
    assert reply.not_in_data == ["The stored alerts do not include raw logs."]
    _, headers, payload = transport.requests[0]
    assert headers["Authorization"] == "Bearer sk-test"
    assert payload["response_format"]["json_schema"]["name"] == "posture_answer"  # type: ignore[index]
    user = payload["messages"][1]["content"]  # type: ignore[index]
    assert "metric:status:open" in user and "Summarise what is open" in user


@pytest.mark.parametrize(
    "response",
    [
        _hosted("metric:invented"),
        _hosted("metric:status:open", "We have blocked the attacker."),
        "not json",
        RuntimeError("network down"),
    ],
)
def test_an_unusable_hosted_answer_falls_back_to_the_builtin_one(
    seeded, make_settings: MakeSettings, response: object
) -> None:
    _, store, _ = seeded
    service = AnalystService(make_settings(groq_api_key="sk-test"), transport=FakeGroq(response))

    reply = service.answer("What is my posture?", [], build_snapshot(store))

    assert reply.mode == "deterministic"
    assert reply.fallback_reason and "built-in answer" in reply.fallback_reason
    assert reply.answer[0].text.startswith("There are 3 stored alerts")


def test_chat_shares_the_hosted_call_budget(seeded, make_settings: MakeSettings) -> None:
    _, store, _ = seeded
    settings = make_settings(groq_api_key="sk-test", analyst_calls_per_minute=1)
    service = AnalystService(settings, transport=FakeGroq(_hosted("metric:status:open")))

    first = service.answer("posture?", [], build_snapshot(store))
    second = service.answer("posture?", [], build_snapshot(store))

    assert (first.mode, second.mode) == ("llm", "deterministic")
    assert "rate limited" in (second.fallback_reason or "")


# --- the endpoint --------------------------------------------------------------


def test_the_endpoint_needs_an_account(seeded) -> None:
    settings, _, _ = seeded
    response = TestClient(create_app(settings)).post(
        "/api/v1/analyst/chat", json={"question": "posture?"}
    )

    assert response.status_code == 401


def test_the_endpoint_answers_from_live_alerts_and_changes_nothing(seeded) -> None:
    settings, store, ids = seeded
    client = TestClient(create_app(settings))
    log_in(client, settings)
    before = [store.get(i) for i in ids]

    response = client.post(
        "/api/v1/analyst/chat",
        json={"question": "What should I prioritize?", "history": [{"role": "user", "text": "hi"}]},
    )

    data = response.json()["data"]
    assert response.status_code == 200
    assert data["mode"] == "deterministic" and "never changes" in data["advisory"]
    assert data["snapshot"]["metrics"]["metric:status:open"] == 2
    assert data["suggested_steps"][0]["cites"] == [f"alert:{ids[0]}"]
    assert [store.get(i) for i in ids] == before


@pytest.mark.parametrize(
    "body",
    [
        {"question": ""},
        {"question": "x" * 501},
        {"question": "ok", "history": [{"role": "system", "text": "x"}]},
    ],
)
def test_the_endpoint_rejects_malformed_questions(seeded, body: dict[str, object]) -> None:
    settings, _, _ = seeded
    client = TestClient(create_app(settings))
    log_in(client, settings)

    assert client.post("/api/v1/analyst/chat", json=body).status_code == 422


def test_each_account_has_an_hourly_question_cap(seeded, make_settings: MakeSettings) -> None:
    settings = make_settings(analyst_chat_per_user_per_hour=2)
    client = TestClient(create_app(settings))
    log_in(client, settings)

    codes = [
        client.post("/api/v1/analyst/chat", json={"question": "posture?"}).status_code
        for _ in range(3)
    ]

    assert codes == [200, 200, 429]


def test_snapshot_counts_open_alerts_by_category(seeded) -> None:
    _, store, _ = seeded

    m = build_snapshot(store).metrics

    assert m["metric:open_category:brute_force"] == 2  # the third is resolved
    assert m["metric:open_category:phishing"] == 0


@pytest.mark.parametrize(
    "text",
    [
        "All open alerts have high confidence (80%-100%).",
        "Most open alerts are brute force.",
        "Every open alert came from one source.",
        "None of the open alerts is phishing.",
    ],
)
def test_a_whole_set_claim_backed_only_by_listed_alerts_is_rejected(seeded, text: str) -> None:
    _, store, ids = seeded
    snapshot = build_snapshot(store)
    content = ChatContent(
        answer=[_statement(text, f"alert:{ids[0]}", f"alert:{ids[1]}")],
        not_in_data=[],
        suggested_steps=[],
    )

    with pytest.raises(GroundingError, match="generalises"):
        validate_chat(content, snapshot)


def test_a_whole_set_claim_citing_an_aggregate_passes(seeded) -> None:
    _, store, ids = seeded
    snapshot = build_snapshot(store)
    content = ChatContent(
        answer=[
            _statement("All 2 open alerts are brute force.", "metric:open_category:brute_force"),
            _statement("The most severe open alert is ALT-1.", f"alert:{ids[0]}"),
            _statement("The most recent high alert is listed.", f"alert:{ids[1]}"),
        ],
        not_in_data=[],
        suggested_steps=[],
    )

    validate_chat(content, snapshot)


def test_builtin_open_summary_includes_open_counts_by_category(seeded) -> None:
    _, store, _ = seeded
    snapshot = build_snapshot(store)

    content = builtin_answer("What's open right now?", snapshot)

    validate_chat(content, snapshot)
    by_type = next(item for item in content.answer if item.text.startswith("Open by type"))
    assert by_type.text == "Open by type: 2 brute force."
    assert by_type.cites == ["metric:open_category:brute_force"]
