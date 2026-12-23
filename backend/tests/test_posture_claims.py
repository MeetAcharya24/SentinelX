"""Comparative and whole-group claims, replayed from answers the hosted model gave live.

The snapshot holds the production counts at the time (37 alerts, 34 open), so each sentence is
judged against the same numbers the model saw. No database is needed.
"""

import pytest

from app.analyst.grounding import GroundingError
from app.analyst.posture import ChatContent, PostureSnapshot, Statement, validate_chat

LIVE = {
    "metric:total": 37,
    **{
        f"metric:severity:{k}": v
        for k, v in {"critical": 1, "high": 19, "medium": 4, "low": 13}.items()
    },
    **{
        f"metric:open_severity:{k}": v
        for k, v in {"critical": 1, "high": 17, "medium": 4, "low": 12}.items()
    },
    **{
        f"metric:status:{k}": v
        for k, v in {"open": 34, "acknowledged": 0, "false_positive": 0, "resolved": 3}.items()
    },
    **{
        f"metric:category:{k}": v
        for k, v in {
            "network_anomaly": 24,
            "brute_force": 6,
            "phishing": 5,
            "known_bad_source": 1,
            "suspicious_activity": 1,
        }.items()
    },
    **{
        f"metric:open_category:{k}": v
        for k, v in {
            "network_anomaly": 23,
            "phishing": 5,
            "brute_force": 4,
            "known_bad_source": 1,
            "suspicious_activity": 1,
        }.items()
    },
}
SNAPSHOT = PostureSnapshot(metrics=LIVE, recent_high=[], open_by_priority=[])


def _check(text: str, *cites: str) -> None:
    content = ChatContent(
        answer=[Statement(text=text, cites=list(cites))], not_in_data=[], suggested_steps=[]
    )
    validate_chat(content, SNAPSHOT)


def test_rankings_are_sorted_highest_count_first() -> None:
    assert SNAPSHOT.rankings["open_severity"] == [
        ("high", 17),
        ("low", 12),
        ("medium", 4),
        ("critical", 1),
    ]
    assert SNAPSHOT.rankings["open_category"][0] == ("network_anomaly", 23)
    assert '"high 17", "low 12", "medium 4", "critical 1"' in SNAPSHOT.for_prompt()


# Every sentence below was written by the hosted model on the live site and was wrong.
@pytest.mark.parametrize(
    ("text", "cites"),
    [
        (
            "Open alerts are dominated by low‑severity (12) and medium‑severity (4) alerts "
            "as well.",
            ["metric:open_severity:low", "metric:open_severity:medium"],
        ),
        (
            "Open alerts are dominated by low‑severity items (12 open), but medium‑severity alerts "
            "(4 open) are also present.",
            ["metric:open_severity:low", "metric:open_severity:medium"],
        ),
        (
            "Phishing alerts are the largest open category (5 open phishing alerts).",
            ["metric:open_category:phishing"],
        ),
        (
            "Network‑anomaly alerts are the next biggest category "
            "(23 open network_anomaly alerts).",
            ["metric:open_category:network_anomaly"],
        ),
        (
            "All resolved alerts (3) are high‑severity brute‑force events.",
            ["metric:status:resolved"],
        ),
        (
            "Medium and low severity alerts are all open (4 medium, 12 low).",
            ["metric:open_severity:medium", "metric:open_severity:low"],
        ),
        (
            "All open alerts have high confidence (80%–100%).",
            ["metric:status:open"],
        ),
    ],
)
def test_observed_wrong_claims_are_rejected(text: str, cites: list[str]) -> None:
    with pytest.raises(GroundingError):
        _check(text, *cites)


# Sentences from the same live runs that the counts do support.
@pytest.mark.parametrize(
    ("text", "cites"),
    [
        (
            "High‑severity alerts dominate the open set with 17 open high alerts.",
            ["metric:open_severity:high"],
        ),
        (
            "By category, network anomalies are the largest group with 23 open alerts.",
            ["metric:open_category:network_anomaly"],
        ),
        (
            "By category, the majority of open alerts are network anomalies (23 open), with "
            "phishing (5 open) and brute‑force (4 open) also active.",
            [
                "metric:open_category:network_anomaly",
                "metric:open_category:phishing",
                "metric:open_category:brute_force",
            ],
        ),
        (
            "Medium‑severity alerts are all open: 4 open medium alerts.",
            ["metric:open_severity:medium"],
        ),
        (
            "Phishing is the next biggest open category with 5 open alerts.",
            ["metric:open_category:phishing"],
        ),
        (
            "Top categories by count: network_anomaly (24), brute_force (6), phishing (5).",
            ["metric:category:network_anomaly"],
        ),
        (
            "The most severe open alert is critical (1 open critical alert).",
            ["metric:open_severity:critical"],
        ),
        ("You have 34 open alerts out of 37 total alerts.", ["metric:status:open", "metric:total"]),
    ],
)
def test_supported_claims_pass(text: str, cites: list[str]) -> None:
    _check(text, *cites)


def test_a_correct_ranking_must_still_cite_the_ranked_group() -> None:
    with pytest.raises(GroundingError, match="does not cite"):
        _check("High-severity alerts dominate the open set.", "metric:status:open")


def test_majority_means_more_than_half() -> None:
    with pytest.raises(GroundingError):
        _check("The majority of open alerts are high severity (17).", "metric:open_severity:high")


def test_none_of_requires_a_zero_count() -> None:
    with pytest.raises(GroundingError):
        _check("None of the open alerts are phishing.", "metric:open_category:phishing")


def test_the_only_claim_backed_by_one_listed_alert_is_rejected() -> None:
    # Seen live four times, citing only the alert ("ALT-0030 · critical, open").
    with pytest.raises(GroundingError, match="does not cite metric:open_severity:critical"):
        _check(
            "The only critical open alert is a phishing email (alert:30).",
            "metric:open_category:phishing",
        )


def test_the_only_claim_citing_its_count_passes() -> None:
    _check("The only critical open alert is a phishing email.", "metric:open_severity:critical")


def test_the_only_claim_needs_a_count_of_one() -> None:
    with pytest.raises(GroundingError, match="is 17"):
        _check("The only high open alert is a phishing email.", "metric:open_severity:high")


def test_only_with_a_number_needs_the_group_count_cited() -> None:
    _check("Phishing has only 5 open alerts.", "metric:open_category:phishing")
    with pytest.raises(GroundingError):
        _check("Phishing has only 5 open alerts.", "metric:status:open")


def test_the_prompt_forbids_citing_the_ranking_field() -> None:
    from app.analyst.posture_llm import SYSTEM_PROMPT

    assert 'Never cite a field name such as "rankings_highest_count_first"' in " ".join(
        SYSTEM_PROMPT.split()
    )
