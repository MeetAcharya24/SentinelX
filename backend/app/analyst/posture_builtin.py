"""The built-in workspace analyst: templated answers from the posture snapshot alone.

It recognises three kinds of question (overall posture, what is open, what to do first) by
keywords and answers each from the same figures a hosted model would see. Anything else gets
the posture overview plus a plain statement that the question itself is not answered.
"""

import re

from app.analyst.posture import (
    CATEGORIES,
    SEVERITIES,
    AlertBrief,
    ChatContent,
    PostureSnapshot,
    Statement,
)

_LABEL = {"false_positive": "false positive"}
_PRIORITY = re.compile(r"priorit|first|focus|urgent|triage|start|next|worst|most important", re.I)
_OPEN = re.compile(r"\bopen\b|outstanding|unresolved|pending|right now|currently|summar", re.I)
_POSTURE = re.compile(r"posture|overview|status|how (?:are|is)|state|count|how many|total", re.I)

CAPABILITY = (
    "The built-in analyst answers only questions about alert counts, what is open and what to "
    "look at first, from the stored alerts; it cannot interpret this question further."
)


def _ref(alert: AlertBrief) -> str:
    return f"ALT-{alert.id:04d}"


def _describe(alert: AlertBrief) -> str:
    where = alert.asset or alert.source
    status = alert.status.replace("_", " ")
    return f"{_ref(alert)} ({alert.severity}, {status}): {alert.title} — {where}"


def _posture(s: PostureSnapshot) -> list[Statement]:
    m = s.metrics
    total = m["metric:total"]
    if total == 0:
        return [Statement(text="There are no stored alerts yet.", cites=["metric:total"])]
    statuses = [
        k for k in ("open", "acknowledged", "resolved", "false_positive") if m[f"metric:status:{k}"]
    ]
    severities = [k for k in SEVERITIES if m[f"metric:severity:{k}"]]
    return [
        Statement(
            text=f"There are {total} stored alerts: "
            + ", ".join(f"{m[f'metric:status:{k}']} {_LABEL.get(k, k)}" for k in statuses)
            + ".",
            cites=["metric:total", *(f"metric:status:{k}" for k in statuses)],
        ),
        Statement(
            text="By severity: "
            + ", ".join(f"{m[f'metric:severity:{k}']} {k}" for k in severities)
            + ".",
            cites=[f"metric:severity:{k}" for k in severities],
        ),
    ]


def _open(s: PostureSnapshot) -> list[Statement]:
    m = s.metrics
    open_total = m["metric:status:open"]
    if open_total == 0:
        return [Statement(text="No alerts are open.", cites=["metric:status:open"])]
    present = [k for k in SEVERITIES if m[f"metric:open_severity:{k}"]]
    lines = [
        Statement(
            text=f"{open_total} alerts are open: "
            + ", ".join(f"{m[f'metric:open_severity:{k}']} {k}" for k in present)
            + ".",
            cites=["metric:status:open", *(f"metric:open_severity:{k}" for k in present)],
        )
    ]
    categories = [k for k in CATEGORIES if m[f"metric:open_category:{k}"]]
    lines.append(
        Statement(
            text="Open by type: "
            + ", ".join(
                f"{m[f'metric:open_category:{k}']} {k.replace('_', ' ')}" for k in categories
            )
            + ".",
            cites=[f"metric:open_category:{k}" for k in categories],
        )
    )
    high = [a for a in s.open_by_priority if a.severity in ("critical", "high")][:4]
    lines += [Statement(text=f"Open: {_describe(a)}.", cites=[a.cite]) for a in high]
    return lines


def _priorities(s: PostureSnapshot) -> tuple[list[Statement], list[Statement]]:
    ranked = s.open_by_priority[:5]
    if not ranked:
        return [
            Statement(
                text="No alerts are open, so nothing is waiting for triage.",
                cites=["metric:status:open"],
            )
        ], []
    answer = [
        Statement(
            text="Open alerts, most severe first (newest first within a severity): "
            + "; ".join(_describe(a) for a in ranked)
            + ".",
            cites=[a.cite for a in ranked],
        )
    ]
    steps = [
        Statement(
            text=f"Review {_ref(a)} first: read its evidence and decide whether to acknowledge "
            "it or mark it a false positive.",
            cites=[a.cite],
        )
        for a in ranked[:2]
    ]
    return answer, steps


def builtin_answer(question: str, snapshot: PostureSnapshot) -> ChatContent:
    wants_priority = bool(_PRIORITY.search(question))
    wants_open = bool(_OPEN.search(question))
    wants_posture = bool(_POSTURE.search(question))
    answer: list[Statement] = []
    steps: list[Statement] = []
    gaps: list[str] = []
    if wants_posture or not (wants_priority or wants_open):
        answer += _posture(snapshot)
    if wants_open:
        answer += _open(snapshot)
    if wants_priority:
        ranked, steps = _priorities(snapshot)
        answer += ranked
    if not (wants_priority or wants_open or wants_posture):
        gaps.append(CAPABILITY)
    return ChatContent(answer=answer[:8], not_in_data=gaps, suggested_steps=steps)
