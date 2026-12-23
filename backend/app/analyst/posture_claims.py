"""Checks on what the workspace analyst says about the whole set of alerts.

Two failure patterns were seen live and are checked here, nothing broader:

1. Comparative claims ("phishing is the largest open category", "open alerts are dominated by
   low severity", "the majority of open alerts are network anomalies") that cite a real count
   but describe its rank wrongly. The group named nearest the comparative word must hold that
   rank in the snapshot's own ranking, and its count must be cited.
2. Whole-group claims ("all resolved alerts are high-severity brute force") that cite a count
   which does not cover the group. Every group and condition named must be covered by one
   cross-count the snapshot actually has (open by severity, open by category), and the counts
   must make the claim true.

Matching is by plain keywords, so a claim phrased some other way is not caught.
"""

import re
from typing import TYPE_CHECKING

from app.analyst.grounding import GroundingError, _plain

if TYPE_CHECKING:
    from app.analyst.posture import ChatContent, PostureSnapshot

SEVERITY_WORDS = {
    name: re.compile(rf"\b{name}\b", re.I) for name in ("critical", "high", "medium", "low")
}
CATEGORY_WORDS = {
    "network_anomaly": re.compile(r"\bnetwork[\s_-]?anomal", re.I),
    "phishing": re.compile(r"\bphishing\b", re.I),
    "brute_force": re.compile(r"\bbrute[\s_-]?force", re.I),
    "known_bad_source": re.compile(r"\bknown[\s_-]?bad", re.I),
    "suspicious_activity": re.compile(r"\bsuspicious\b", re.I),
}
STATUS_WORDS = {
    "open": re.compile(r"\bopen\b", re.I),
    "acknowledged": re.compile(r"\backnowledged\b", re.I),
    "resolved": re.compile(r"\bresolved\b", re.I),
    "false_positive": re.compile(r"\bfalse[\s_-]?positives?\b", re.I),
}

_TOP = re.compile(
    r"\b(?:largest|biggest|dominat\w*|most common|most frequent"
    r"|most concerning (?:category|severity|type|group))\b",
    re.I,
)
_SECOND = re.compile(r"\b(?:next|second)[\s-](?:largest|biggest|most common)\b", re.I)
_MAJORITY = re.compile(r"\bmajority\b", re.I)
_ONLY = re.compile(r"\bonly\b", re.I)
_THE_ONLY_ONE = re.compile(r"\bthe only\b(?:(?!\balerts\b).)*?\balert\b", re.I)
_ALL = re.compile(r"\b(?:all|every|none of)\b", re.I)


def _mentions(text: str, words: dict[str, re.Pattern[str]]) -> list[tuple[int, str]]:
    found = []
    for name, pattern in words.items():
        found += [(match.start(), name) for match in pattern.finditer(text)]
    return sorted(found)


def _nearest_group(text: str, at: int) -> tuple[str, str] | None:
    """The severity or category named closest to position `at`, as (dimension, name)."""
    candidates = [(pos, "severity", name) for pos, name in _mentions(text, SEVERITY_WORDS)]
    candidates += [(pos, "category", name) for pos, name in _mentions(text, CATEGORY_WORDS)]
    if not candidates:
        return None
    _, dimension, name = min(candidates, key=lambda c: abs(c[0] - at))
    return dimension, name


def _key(scope_open: bool, dimension: str, name: str) -> str:
    return f"metric:{'open_' if scope_open else ''}{dimension}:{name}"


def _check_comparative(text: str, cites: list[str], snapshot: "PostureSnapshot") -> None:
    for pattern, kind in ((_SECOND, "second"), (_MAJORITY, "majority"), (_TOP, "top")):
        match = pattern.search(text)
        if not match:
            continue
        group = _nearest_group(text, match.start())
        if group is None:
            return  # ranks nothing this check knows about
        dimension, name = group
        scope_open = bool(STATUS_WORDS["open"].search(text))
        key = _key(scope_open, dimension, name)
        if key not in cites:
            raise GroundingError(f"{match.group(0)!r} about {name} does not cite {key}")
        ranking = snapshot.rankings[f"{'open_' if scope_open else ''}{dimension}"]
        counts = dict(ranking)
        values = sorted(set(counts.values()), reverse=True)
        count = counts[name]
        if kind == "top":
            supported = count == values[0] and count > 0
        elif kind == "second":
            supported = len(values) > 1 and count == values[1] and count > 0
        else:
            whole = sum(counts.values())
            supported = count * 2 > whole
        if not supported:
            raise GroundingError(
                f"{match.group(0)!r} about {name} does not match the counts ({ranking})"
            )
        return


def _check_only(text: str, cites: list[str], snapshot: "PostureSnapshot") -> None:
    """ "Only" about a severity or category rests on that group's count, never on one listed
    alert; "the only <group> alert" also needs that count to be exactly 1."""
    match = _ONLY.search(text)
    if not match:
        return
    group = _nearest_group(text, match.start())
    if group is None:
        return
    dimension, name = group
    key = _key(bool(STATUS_WORDS["open"].search(text)), dimension, name)
    if key not in cites:
        raise GroundingError(f"'only' about {name} does not cite {key}")
    if _THE_ONLY_ONE.search(text) and snapshot.metrics.get(key) != 1:
        raise GroundingError(f"'the only' {name} alert, but {key} is {snapshot.metrics.get(key)}")


def _check_whole_group(text: str, snapshot: "PostureSnapshot") -> None:
    quantifier = _ALL.search(text)
    if not quantifier:
        return
    none = quantifier.group(0).lower().startswith("none")
    severities = [name for _, name in _mentions(text, SEVERITY_WORDS)]
    categories = [name for _, name in _mentions(text, CATEGORY_WORDS)]
    statuses = [name for _, name in _mentions(text, STATUS_WORDS)]
    named = len(set(severities)) + len(set(categories)) + len(set(statuses))
    if named <= 1:
        return  # "all 3 resolved alerts": one group, nothing said about it beyond its size
    if statuses and set(statuses) != {"open"}:
        raise GroundingError(
            "an all/none claim combines a status other than open with another group"
        )
    if severities and categories:
        raise GroundingError("an all/none claim combines severity and category; no count covers it")
    if not statuses:
        raise GroundingError("an all/none claim combines groups no count covers")
    dimension, names = ("severity", severities) if severities else ("category", categories)
    m = snapshot.metrics
    open_total = m["metric:status:open"]
    for name in set(names):
        open_count = m[f"metric:open_{dimension}:{name}"]
        group_total = m[f"metric:{dimension}:{name}"]
        # "None of the open alerts are <name>", else either "all <name> alerts are open" or
        # "all open alerts are <name>" must hold.
        holds = open_count == 0 if none else open_count in (group_total, open_total)
        if not holds:
            raise GroundingError(
                f"an all/none claim about open and {name} is not what the counts say"
            )


def check_claims(content: "ChatContent", snapshot: "PostureSnapshot") -> None:
    """Raises GroundingError for a comparative or whole-group claim the counts do not back."""
    for item in content.answer:
        text = _plain(item.text)
        _check_comparative(text, item.cites, snapshot)
        _check_only(text, item.cites, snapshot)
        _check_whole_group(text, snapshot)
