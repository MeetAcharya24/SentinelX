"""Postgres persistence for alerts.

Stores take a shared connection pool (`app.core.db.get_pool`) rather than opening a
connection per call: unlike a local SQLite file, a networked Postgres call pays a
real round trip, so connections are reused. Schema creation lives in `app.core.db`,
run once per database rather than once per store instance.
"""

import hashlib
import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from psycopg import Connection
from psycopg.rows import DictRow
from psycopg_pool import ConnectionPool

from app.detection.alerts import (
    SEVERITY_ORDER,
    AlertCandidate,
    AlertCategory,
    AlertSeverity,
    Evidence,
    EvidenceKind,
)

STATUSES: tuple[str, ...] = ("open", "acknowledged", "false_positive", "resolved")
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
MAX_NOTE_CHARS = 2000

_SEVERITY_RANK_SQL = (
    "CASE severity "
    + " ".join(f"WHEN '{name}' THEN {rank}" for rank, name in enumerate(SEVERITY_ORDER))
    + " END"
)
_COLUMNS = (
    "a.id, a.created_at, a.occurred_at, a.severity, a.confidence, a.category, a.source,"
    " a.asset, a.title, a.evidence, a.status, a.demo, a.created_by_user_id, u.email"
    " AS created_by_email"
)
_FROM = "FROM alerts a LEFT JOIN users u ON u.id = a.created_by_user_id"


@dataclass(frozen=True)
class StoredNote:
    id: int
    created_at: datetime
    text: str
    # Who wrote it. Both are None only for notes written before accounts existed.
    author_user_id: int | None = None
    author_email: str | None = None


@dataclass(frozen=True)
class StoredStatusChange:
    status: str
    changed_at: datetime
    changed_by_user_id: int | None = None
    changed_by_email: str | None = None


@dataclass(frozen=True)
class StoredAlert:
    id: int
    created_at: datetime
    occurred_at: datetime | None
    severity: AlertSeverity
    confidence: int
    category: AlertCategory
    source: str
    asset: str | None
    title: str
    evidence: tuple[Evidence, ...]
    status: str
    # True when the alert came from labelled demo input, never from a real upload.
    demo: bool
    # Who uploaded the input that produced this alert. None for startup-seeded data.
    created_by_user_id: int | None = None
    created_by_email: str | None = None
    # Analyst notes, oldest first.
    notes: tuple[StoredNote, ...] = ()
    # Every status this alert has had, oldest first (including the initial `open`).
    status_history: tuple[StoredStatusChange, ...] = ()


@dataclass(frozen=True)
class AlertFilter:
    severities: Sequence[AlertSeverity] = ()
    categories: Sequence[AlertCategory] = ()
    statuses: Sequence[str] = ()
    source: str | None = None
    created_from: datetime | None = None
    created_to: datetime | None = None
    min_confidence: int | None = None
    demo: bool | None = None
    newest_first: bool = True  # False sorts by severity, then newest
    limit: int = DEFAULT_PAGE_SIZE
    offset: int = 0


def _iso(value: datetime) -> str:
    """UTC with a fixed layout, so text comparison in SQL matches time order."""
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _without_intel_matches(evidence: str) -> str:
    """Evidence JSON minus threat_intel_match items; unchanged text when there are none."""
    if EvidenceKind.THREAT_INTEL_MATCH.value not in evidence:
        return evidence
    items = json.loads(evidence)
    kept = [item for item in items if item.get("kind") != EvidenceKind.THREAT_INTEL_MATCH.value]
    return json.dumps(kept)


def _fingerprint(
    *,
    category: str,
    source: str,
    asset: str | None,
    title: str,
    occurred_at: str | None,
    severity: str,
    confidence: int,
    evidence: str,
    demo: bool,
) -> str:
    """Hash of everything that makes an alert what it is, so a repeat can be recognised.

    Detection time is left out on purpose. Demo and real copies stay separate, and a
    changed score, severity or evidence (for example after retraining) is a new alert.
    Threat-intelligence matches are left out too: they record when the cache was last
    refreshed, which would otherwise make a repeated upload look like a new finding.
    """
    evidence = _without_intel_matches(evidence)
    payload = json.dumps(
        [category, source, asset, title, occurred_at, severity, confidence, evidence, demo]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class IngestOutcome:
    """The stored alert for every candidate, and how many were already on file."""

    alerts: list["StoredAlert"]
    duplicates: int


def _evidence_json(evidence: Sequence[Evidence]) -> str:
    return json.dumps(
        [
            {
                "kind": item.kind.value,
                "name": item.name,
                "description": item.description,
                "value": item.value,
                "examples": list(item.examples),
            }
            for item in evidence
        ]
    )


def _evidence_from_json(text: str) -> tuple[Evidence, ...]:
    return tuple(
        Evidence(
            kind=EvidenceKind(item["kind"]),
            name=item["name"],
            description=item["description"],
            value=item["value"],
            examples=tuple(item["examples"]),
        )
        for item in json.loads(text)
    )


def _alert_from_row(
    row: DictRow,
    notes: Sequence[StoredNote] = (),
    status_history: Sequence[StoredStatusChange] = (),
) -> StoredAlert:
    occurred = row["occurred_at"]
    return StoredAlert(
        id=row["id"],
        created_at=datetime.fromisoformat(row["created_at"]),
        occurred_at=datetime.fromisoformat(occurred) if occurred else None,
        severity=AlertSeverity(row["severity"]),
        confidence=row["confidence"],
        category=AlertCategory(row["category"]),
        source=row["source"],
        asset=row["asset"],
        title=row["title"],
        evidence=_evidence_from_json(row["evidence"]),
        status=row["status"],
        demo=bool(row["demo"]),
        created_by_user_id=row["created_by_user_id"],
        created_by_email=row["created_by_email"],
        notes=tuple(notes),
        status_history=tuple(status_history),
    )


def _notes_by_alert(
    connection: Connection[DictRow], alert_ids: Sequence[int]
) -> dict[int, list[StoredNote]]:
    """Notes for several alerts in one query, oldest first."""
    grouped: dict[int, list[StoredNote]] = {alert_id: [] for alert_id in alert_ids}
    if not alert_ids:
        return grouped
    marks = ", ".join(["%s"] * len(alert_ids))
    rows = connection.execute(
        "SELECT n.id, n.alert_id, n.created_at, n.text, n.author_user_id, u.email"
        " AS author_email FROM alert_notes n LEFT JOIN users u ON u.id = n.author_user_id"
        f" WHERE n.alert_id IN ({marks}) ORDER BY n.id",
        list(alert_ids),
    ).fetchall()
    for row in rows:
        grouped[row["alert_id"]].append(
            StoredNote(
                row["id"],
                datetime.fromisoformat(row["created_at"]),
                row["text"],
                author_user_id=row["author_user_id"],
                author_email=row["author_email"],
            )
        )
    return grouped


def _status_history_by_alert(
    connection: Connection[DictRow], alert_ids: Sequence[int]
) -> dict[int, list[StoredStatusChange]]:
    """Status history for several alerts in one query, oldest first."""
    grouped: dict[int, list[StoredStatusChange]] = {alert_id: [] for alert_id in alert_ids}
    if not alert_ids:
        return grouped
    marks = ", ".join(["%s"] * len(alert_ids))
    rows = connection.execute(
        "SELECT h.alert_id, h.status, h.changed_at, h.changed_by_user_id, u.email"
        " AS changed_by_email FROM alert_status_history h"
        " LEFT JOIN users u ON u.id = h.changed_by_user_id"
        f" WHERE h.alert_id IN ({marks}) ORDER BY h.id",
        list(alert_ids),
    ).fetchall()
    for row in rows:
        grouped[row["alert_id"]].append(
            StoredStatusChange(
                status=row["status"],
                changed_at=datetime.fromisoformat(row["changed_at"]),
                changed_by_user_id=row["changed_by_user_id"],
                changed_by_email=row["changed_by_email"],
            )
        )
    return grouped


def _where(criteria: AlertFilter) -> tuple[str, list[object]]:
    clauses: list[str] = []
    params: list[object] = []
    for column, values in (
        ("a.severity", [v.value for v in criteria.severities]),
        ("a.category", [v.value for v in criteria.categories]),
        ("a.status", list(criteria.statuses)),
    ):
        if values:
            marks = ", ".join(["%s"] * len(values))
            clauses.append(f"{column} IN ({marks})")
            params.extend(values)
    simple = (
        ("a.source = %s", criteria.source),
        ("a.created_at >= %s", _iso(criteria.created_from) if criteria.created_from else None),
        ("a.created_at <= %s", _iso(criteria.created_to) if criteria.created_to else None),
        ("a.confidence >= %s", criteria.min_confidence),
        ("a.demo = %s", None if criteria.demo is None else criteria.demo),
    )
    for clause, value in simple:
        if value is not None:
            clauses.append(clause)
            params.append(value)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


# Rows per multi-row INSERT: 12 parameters each, well inside Postgres's 65,535 limit.
_INSERT_CHUNK = 500


def _ids_by_fingerprint(connection: Connection[DictRow], fingerprints: list[str]) -> dict[str, int]:
    """Ids of already-stored alerts for these fingerprints, in one query."""
    if not fingerprints:
        return {}
    found = connection.execute(
        "SELECT id, fingerprint FROM alerts WHERE fingerprint = ANY(%s)", (fingerprints,)
    ).fetchall()
    return {row["fingerprint"]: row["id"] for row in found}


def _insert_alerts(
    connection: Connection[DictRow],
    rows: list[tuple[object, ...]],
    created: str,
    user_id: int | None,
) -> dict[str, int]:
    """Inserts new alerts and their opening status entry with multi-row statements.

    One round trip per chunk instead of several per alert: against a networked
    database that is what keeps seeding and large uploads fast. Returns the new ids
    keyed by fingerprint.
    """
    new_ids: dict[str, int] = {}
    for start in range(0, len(rows), _INSERT_CHUNK):
        chunk = rows[start : start + _INSERT_CHUNK]
        marks = ", ".join(["(" + ", ".join(["%s"] * 12) + ", 'open')"] * len(chunk))
        returned = connection.execute(
            "INSERT INTO alerts (created_at, occurred_at, severity, confidence, category,"
            " source, asset, title, evidence, demo, fingerprint, created_by_user_id, status)"
            f" VALUES {marks} RETURNING id, fingerprint",
            [value for params in chunk for value in params],
        ).fetchall()
        if len(returned) != len(chunk):
            raise RuntimeError("the database did not return an id for every new alert")
        new_ids.update({row["fingerprint"]: row["id"] for row in returned})
        history = ", ".join(["(%s, 'open', %s, %s)"] * len(returned))
        connection.execute(
            "INSERT INTO alert_status_history (alert_id, status, changed_by_user_id, changed_at)"
            f" VALUES {history}",
            [value for row in returned for value in (row["id"], user_id, created)],
        )
    return new_ids


class AlertStore:
    def __init__(self, pool: ConnectionPool[DictRow]) -> None:
        self._pool = pool

    @contextmanager
    def _connect(self) -> Iterator[Connection[DictRow]]:
        with self._pool.connection() as connection:
            yield connection

    def add_many(
        self,
        candidates: Sequence[AlertCandidate],
        *,
        demo: bool,
        now: datetime | None = None,
        created_by_user_id: int | None = None,
    ) -> list[StoredAlert]:
        """Stores candidates, skipping repeats; returns the stored alert for each."""
        return self.ingest(
            candidates, demo=demo, now=now, created_by_user_id=created_by_user_id
        ).alerts

    def ingest(
        self,
        candidates: Sequence[AlertCandidate],
        *,
        demo: bool,
        now: datetime | None = None,
        created_by_user_id: int | None = None,
    ) -> IngestOutcome:
        """Stores every new candidate in one transaction, stamped with the detection time.

        A candidate whose content matches an alert already stored (same fingerprint) is
        not stored again: the existing alert, with its status and notes, is returned
        and counted as a duplicate. `created_by_user_id` is the uploader; None for
        startup-seeded data.
        """
        created = _iso(now or datetime.now(UTC))
        rows: list[tuple[str, tuple[object, ...]]] = []
        for candidate in candidates:
            occurred = _iso(candidate.occurred_at) if candidate.occurred_at else None
            evidence = _evidence_json(candidate.evidence)
            fingerprint = _fingerprint(
                category=candidate.category.value,
                source=candidate.source,
                asset=candidate.asset,
                title=candidate.title,
                occurred_at=occurred,
                severity=candidate.severity.value,
                confidence=candidate.confidence,
                evidence=evidence,
                demo=demo,
            )
            rows.append(
                (
                    fingerprint,
                    (
                        created,
                        occurred,
                        candidate.severity.value,
                        candidate.confidence,
                        candidate.category.value,
                        candidate.source,
                        candidate.asset,
                        candidate.title,
                        evidence,
                        demo,
                        fingerprint,
                        created_by_user_id,
                    ),
                )
            )
        with self._connect() as connection:
            ids_by_fingerprint = _ids_by_fingerprint(connection, [key for key, _ in rows])
            fresh: dict[str, tuple[object, ...]] = {}
            for key, params in rows:
                if key not in ids_by_fingerprint and key not in fresh:
                    fresh[key] = params
            ids_by_fingerprint.update(
                _insert_alerts(connection, list(fresh.values()), created, created_by_user_id)
            )
            ids = [ids_by_fingerprint[key] for key, _ in rows]
            alerts = self._load_many(connection, ids)
        return IngestOutcome(alerts=alerts, duplicates=len(rows) - len(fresh))

    def _load_many(self, connection: Connection[DictRow], ids: Sequence[int]) -> list[StoredAlert]:
        """The stored alert for each id (repeats kept, order kept), in three queries."""
        unique = list(dict.fromkeys(ids))
        if not unique:
            return []
        rows = connection.execute(
            f"SELECT {_COLUMNS} {_FROM} WHERE a.id = ANY(%s)", (unique,)
        ).fetchall()
        notes = _notes_by_alert(connection, unique)
        history = _status_history_by_alert(connection, unique)
        by_id = {
            row["id"]: _alert_from_row(row, notes[row["id"]], history[row["id"]]) for row in rows
        }
        return [by_id[alert_id] for alert_id in ids if alert_id in by_id]

    def get(self, alert_id: int) -> StoredAlert | None:
        with self._connect() as connection:
            return self._load(connection, alert_id)

    @staticmethod
    def _load(connection: Connection[DictRow], alert_id: int) -> StoredAlert | None:
        row = connection.execute(
            f"SELECT {_COLUMNS} {_FROM} WHERE a.id = %s", (alert_id,)
        ).fetchone()
        if row is None:
            return None
        notes = _notes_by_alert(connection, [alert_id])[alert_id]
        history = _status_history_by_alert(connection, [alert_id])[alert_id]
        return _alert_from_row(row, notes, history)

    def update(
        self,
        alert_id: int,
        *,
        status: str | None = None,
        note: str | None = None,
        now: datetime | None = None,
        actor_user_id: int | None = None,
    ) -> StoredAlert | None:
        """Sets the status and/or appends a note in one transaction.

        Any status can follow any other, so a mistaken change can be undone. Each
        status change is recorded in `alert_status_history` with who made it, and a
        note records its author, both via `actor_user_id` (the logged-in caller).
        Returns None when the alert does not exist; raises ValueError for an unknown
        status or a note that is empty or too long.
        """
        if status is not None and status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        text = note.strip() if note is not None else None
        if text is not None and not 1 <= len(text) <= MAX_NOTE_CHARS:
            raise ValueError(f"a note must be 1 to {MAX_NOTE_CHARS} characters")
        stamp = _iso(now or datetime.now(UTC))
        with self._connect() as connection:
            if (
                connection.execute("SELECT 1 FROM alerts WHERE id = %s", (alert_id,)).fetchone()
                is None
            ):
                return None
            if status is not None:
                connection.execute(
                    "UPDATE alerts SET status = %s WHERE id = %s", (status, alert_id)
                )
                connection.execute(
                    "INSERT INTO alert_status_history"
                    " (alert_id, status, changed_by_user_id, changed_at)"
                    " VALUES (%s, %s, %s, %s)",
                    (alert_id, status, actor_user_id, stamp),
                )
            if text is not None:
                connection.execute(
                    "INSERT INTO alert_notes (alert_id, created_at, text, author_user_id)"
                    " VALUES (%s, %s, %s, %s)",
                    (alert_id, stamp, text, actor_user_id),
                )
            return self._load(connection, alert_id)

    def status_counts(self) -> list[tuple[str, str, str, int]]:
        """(severity, status, category, count) for every combination present, in one query."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT severity, status, category, COUNT(*) AS n FROM alerts"
                " GROUP BY severity, status, category"
            ).fetchall()
        return [(row["severity"], row["status"], row["category"], row["n"]) for row in rows]

    def query(self, criteria: AlertFilter) -> tuple[list[StoredAlert], int]:
        """One page of matching alerts and the total number matching."""
        where, params = _where(criteria)
        order = (
            "a.created_at DESC, a.id DESC"
            if criteria.newest_first
            else f"{_SEVERITY_RANK_SQL.replace('severity', 'a.severity')} DESC,"
            " a.created_at DESC, a.id DESC"
        )
        limit = max(1, min(criteria.limit, MAX_PAGE_SIZE))
        with self._connect() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) AS n FROM alerts a{where}", params
            ).fetchone()["n"]
            rows = connection.execute(
                f"SELECT {_COLUMNS} {_FROM}{where} ORDER BY {order} LIMIT %s OFFSET %s",
                [*params, limit, max(0, criteria.offset)],
            ).fetchall()
            ids = [row["id"] for row in rows]
            notes = _notes_by_alert(connection, ids)
            history = _status_history_by_alert(connection, ids)
        return [_alert_from_row(row, notes[row["id"]], history[row["id"]]) for row in rows], total
