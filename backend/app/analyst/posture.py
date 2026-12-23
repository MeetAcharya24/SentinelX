"""The workspace-wide analyst: questions about the alert posture as a whole.

A question is answered only from a `PostureSnapshot`: counts of stored alerts by severity,
status and category, plus short lists of the newest high/critical alerts and the open alerts
ranked by severity. Every statement must cite keys from that snapshot (`metric:<name>` or
`alert:<id>`), and the same mechanical checks as the per-alert analyst apply: no citation
that is not in the snapshot, no address or hostname that is not in it, and no claim that an
action was taken. The answer is advice to a person; nothing here changes an alert.
"""

import json
import re
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints

from app.analyst.grounding import (
    _ACTION_CLAIM,
    _HOSTNAME,
    _IPV4,
    GroundingError,
    _plain,
)
from app.analyst.posture_claims import check_claims
from app.detection.alerts import AlertCategory, AlertSeverity
from app.storage.alerts import AlertFilter, AlertStore, StoredAlert

STATUSES = ("open", "acknowledged", "false_positive", "resolved")
SEVERITIES = ("critical", "high", "medium", "low")
CATEGORIES = tuple(category.value for category in AlertCategory)
LISTED_ALERTS = 8
MAX_STATEMENTS = 8
MAX_STEPS = 5
MAX_GAPS = 5
MAX_TEXT_CHARS = 700

Text = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_TEXT_CHARS)
]
Cites = Annotated[list[str], Field(min_length=1, max_length=12)]


class Statement(BaseModel):
    text: Text
    cites: Cites


class ChatContent(BaseModel):
    """What a provider produces for one question."""

    answer: Annotated[list[Statement], Field(min_length=1, max_length=MAX_STATEMENTS)]
    # What the question asked that the stored alerts cannot answer.
    not_in_data: Annotated[list[Text], Field(max_length=MAX_GAPS)]
    suggested_steps: Annotated[list[Statement], Field(max_length=MAX_STEPS)]


class AlertBrief(BaseModel):
    id: int
    cite: str
    title: str
    severity: str
    status: str
    category: str
    confidence: int
    source: str
    asset: str | None
    created_at: datetime


class PostureSnapshot(BaseModel):
    """Everything the workspace analyst may talk about, with each figure under its cite key."""

    metrics: dict[str, int]
    recent_high: list[AlertBrief]
    open_by_priority: list[AlertBrief]

    @property
    def alerts(self) -> list[AlertBrief]:
        seen: dict[int, AlertBrief] = {}
        for alert in [*self.open_by_priority, *self.recent_high]:
            seen.setdefault(alert.id, alert)
        return list(seen.values())

    @property
    def valid_cites(self) -> frozenset[str]:
        return frozenset([*self.metrics, *(alert.cite for alert in self.alerts)])

    @property
    def corpus(self) -> str:
        parts = [f"{a.title}\n{a.source}\n{a.asset or ''}" for a in self.alerts]
        return "\n".join(parts).lower()

    @property
    def rankings(self) -> dict[str, list[tuple[str, int]]]:
        """Counts per severity and per category, largest first (ties in a fixed order), for
        open alerts and for all alerts: the only basis for "largest", "dominated by" and such."""

        def ranked(prefix: str, names: tuple[str, ...]) -> list[tuple[str, int]]:
            pairs = [(name, self.metrics.get(f"{prefix}{name}", 0)) for name in names]
            return sorted(pairs, key=lambda pair: -pair[1])

        return {
            "open_severity": ranked("metric:open_severity:", SEVERITIES),
            "open_category": ranked("metric:open_category:", CATEGORIES),
            "severity": ranked("metric:severity:", SEVERITIES),
            "category": ranked("metric:category:", CATEGORIES),
        }

    def for_prompt(self) -> str:
        return json.dumps(
            {
                "metrics": self.metrics,
                "rankings_highest_count_first": {
                    name: [f"{group} {count}" for group, count in pairs]
                    for name, pairs in self.rankings.items()
                },
                "open_alerts_most_severe_first": [_prompt_alert(a) for a in self.open_by_priority],
                "newest_high_or_critical_alerts": [_prompt_alert(a) for a in self.recent_high],
            },
            ensure_ascii=False,
        )


def _prompt_alert(alert: AlertBrief) -> dict[str, object]:
    return alert.model_dump(mode="json", exclude={"id"})


def _brief(alert: StoredAlert) -> AlertBrief:
    return AlertBrief(
        id=alert.id,
        cite=f"alert:{alert.id}",
        title=alert.title[:200],
        severity=alert.severity.value,
        status=alert.status,
        category=alert.category.value,
        confidence=alert.confidence,
        source=alert.source[:200],
        asset=alert.asset[:200] if alert.asset else None,
        created_at=alert.created_at,
    )


def build_snapshot(store: AlertStore) -> PostureSnapshot:
    metrics: dict[str, int] = {"metric:total": 0}
    for name in SEVERITIES:
        metrics[f"metric:severity:{name}"] = 0
        metrics[f"metric:open_severity:{name}"] = 0
    for name in STATUSES:
        metrics[f"metric:status:{name}"] = 0
    for name in CATEGORIES:
        metrics[f"metric:category:{name}"] = 0
        metrics[f"metric:open_category:{name}"] = 0
    for severity, status, category, count in store.status_counts():
        metrics["metric:total"] += count
        metrics[f"metric:severity:{severity}"] = (
            metrics.get(f"metric:severity:{severity}", 0) + count
        )
        metrics[f"metric:status:{status}"] = metrics.get(f"metric:status:{status}", 0) + count
        metrics[f"metric:category:{category}"] = (
            metrics.get(f"metric:category:{category}", 0) + count
        )
        if status == "open":
            for key in (f"metric:open_severity:{severity}", f"metric:open_category:{category}"):
                metrics[key] = metrics.get(key, 0) + count
    recent, _ = store.query(
        AlertFilter(severities=(AlertSeverity.CRITICAL, AlertSeverity.HIGH), limit=LISTED_ALERTS)
    )
    open_first, _ = store.query(
        AlertFilter(statuses=("open",), newest_first=False, limit=LISTED_ALERTS)
    )
    return PostureSnapshot(
        metrics=metrics,
        recent_high=[_brief(a) for a in recent],
        open_by_priority=[_brief(a) for a in open_first],
    )


# "All", "every", "none", "most" (but not "most severe" or "most recent") and the like make a
# claim about the whole set, which only an aggregate count can back: the listed alerts are a
# sample of at most 16.
_WHOLE_SET = re.compile(
    r"\b(?:all|every|none|no other|majority|entire|always)\b"
    r"|\bmost\b(?!\s+(?:severe|recent|recently|urgent|important|critical|pressing))",
    re.I,
)


def validate_chat(content: ChatContent, snapshot: PostureSnapshot) -> None:
    """Raises GroundingError unless every statement is cited, traceable and advisory.

    An answer item that generalises over the whole set ("all open alerts ...") must cite at
    least one aggregate metric; citing only listed alerts is generalising from a sample. This
    is a partial check: it cannot tell whether the metric cited actually supports the claim."""
    valid = snapshot.valid_cites
    for label, items in (("answer", content.answer), ("step", content.suggested_steps)):
        for index, item in enumerate(items, start=1):
            unknown = [cite for cite in item.cites if cite not in valid]
            if unknown:
                raise GroundingError(f"{label} {index} cites something not in the data: {unknown}")
    for index, item in enumerate(content.answer, start=1):
        match = _WHOLE_SET.search(_plain(item.text))
        if match and not any(cite.startswith("metric:") for cite in item.cites):
            raise GroundingError(
                f"answer {index} generalises ({match.group(0)!r}) from listed alerts only"
            )
    check_claims(content, snapshot)
    corpus = snapshot.corpus
    texts = [
        *(item.text for item in content.answer),
        *content.not_in_data,
        *(item.text for item in content.suggested_steps),
    ]
    for text in map(_plain, texts):
        if _ACTION_CLAIM.search(text):
            raise GroundingError("the text claims an action was taken")
        for token in [*_IPV4.findall(text), *_HOSTNAME.findall(text)]:
            if token.lower() not in corpus:
                raise GroundingError(f"the text mentions {token!r}, which is not in the data")
