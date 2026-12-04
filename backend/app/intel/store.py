"""Postgres cache of indicators of compromise (IOCs) pulled from the public feeds.

Lives in the same database as the alerts. `threat_intel_iocs` holds one row per
(feed, type, value); `threat_intel_feeds` records when each feed was last attempted
and last refreshed, so the job can respect its schedule and alerts can say how old
the data they matched is. Takes a shared connection pool; schema creation lives in
`app.core.db`.
"""

from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from psycopg import Connection
from psycopg.rows import DictRow
from psycopg_pool import ConnectionPool

_QUERY_CHUNK = 500


@dataclass(frozen=True)
class Ioc:
    ioc_type: str
    value: str
    first_seen: datetime | None = None
    malware: str | None = None
    confidence: int | None = None


@dataclass(frozen=True)
class CachedIoc:
    source: str
    ioc_type: str
    value: str
    first_seen: datetime | None
    fetched_at: datetime
    malware: str | None
    confidence: int | None
    # When the whole feed was last refreshed successfully.
    feed_refreshed_at: datetime | None


@dataclass(frozen=True)
class FeedState:
    source: str
    last_attempt_at: datetime
    last_success_at: datetime | None
    last_error: str | None
    ioc_count: int


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


class IntelStore:
    def __init__(self, pool: ConnectionPool[DictRow]) -> None:
        self._pool = pool

    @contextmanager
    def _connect(self) -> Iterator[Connection[DictRow]]:
        with self._pool.connection() as connection:
            yield connection

    def feed_state(self, source: str) -> FeedState | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM threat_intel_feeds WHERE source = %s", (source,)
            ).fetchone()
        if row is None:
            return None
        return FeedState(
            source=row["source"],
            last_attempt_at=datetime.fromisoformat(row["last_attempt_at"]),
            last_success_at=_parse(row["last_success_at"]),
            last_error=row["last_error"],
            ioc_count=row["ioc_count"],
        )

    def record_failure(self, source: str, error: str, *, now: datetime) -> None:
        """Notes a failed attempt; cached indicators and the last success stay as they were."""
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO threat_intel_feeds (source, last_attempt_at, last_error)"
                " VALUES (%s, %s, %s) ON CONFLICT (source) DO UPDATE SET"
                " last_attempt_at = EXCLUDED.last_attempt_at, last_error = EXCLUDED.last_error",
                (source, _iso(now), error),
            )

    def replace_feed(self, source: str, iocs: Iterable[Ioc], *, now: datetime) -> int:
        """Swaps the feed's cached indicators for this list (an empty list is valid)."""
        with self._connect() as connection:
            connection.execute("DELETE FROM threat_intel_iocs WHERE source = %s", (source,))
            count = self._insert(connection, source, iocs, now)
            self._mark_success(connection, source, now, count)
        return count

    def merge_feed(
        self, source: str, iocs: Iterable[Ioc], *, now: datetime, keep_since: datetime
    ) -> int:
        """Adds or updates indicators, then drops those first seen before `keep_since`.

        Returns how many indicators the feed has cached afterwards.
        """
        with self._connect() as connection:
            self._insert(connection, source, iocs, now)
            connection.execute(
                "DELETE FROM threat_intel_iocs WHERE source = %s"
                " AND first_seen IS NOT NULL AND first_seen < %s",
                (source, _iso(keep_since)),
            )
            total = connection.execute(
                "SELECT COUNT(*) AS n FROM threat_intel_iocs WHERE source = %s", (source,)
            ).fetchone()["n"]
            self._mark_success(connection, source, now, total)
        return int(total)

    @staticmethod
    def _insert(
        connection: Connection[DictRow], source: str, iocs: Iterable[Ioc], now: datetime
    ) -> int:
        rows = [
            (
                source,
                ioc.ioc_type,
                ioc.value,
                _iso(ioc.first_seen) if ioc.first_seen else None,
                _iso(now),
                ioc.malware,
                ioc.confidence,
            )
            for ioc in iocs
        ]
        if rows:
            with connection.cursor() as cursor:
                cursor.executemany(
                    "INSERT INTO threat_intel_iocs"
                    " (source, ioc_type, value, first_seen, fetched_at, malware, confidence)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s)"
                    " ON CONFLICT (source, ioc_type, value) DO UPDATE SET"
                    " fetched_at = EXCLUDED.fetched_at, malware = EXCLUDED.malware,"
                    " confidence = EXCLUDED.confidence,"
                    " first_seen = COALESCE(threat_intel_iocs.first_seen, EXCLUDED.first_seen)",
                    rows,
                )
        return len(rows)

    @staticmethod
    def _mark_success(
        connection: Connection[DictRow], source: str, now: datetime, count: int
    ) -> None:
        connection.execute(
            "INSERT INTO threat_intel_feeds"
            " (source, last_attempt_at, last_success_at, last_error, ioc_count)"
            " VALUES (%s, %s, %s, NULL, %s) ON CONFLICT (source) DO UPDATE SET"
            " last_attempt_at = EXCLUDED.last_attempt_at,"
            " last_success_at = EXCLUDED.last_success_at, last_error = NULL,"
            " ioc_count = EXCLUDED.ioc_count",
            (source, _iso(now), _iso(now), count),
        )

    def find(self, ioc_type: str, values: Sequence[str]) -> list[CachedIoc]:
        """Cached indicators of one type whose value is exactly one of `values`."""
        unique = list(dict.fromkeys(values))
        found: list[CachedIoc] = []
        with self._connect() as connection:
            for start in range(0, len(unique), _QUERY_CHUNK):
                chunk = unique[start : start + _QUERY_CHUNK]
                marks = ", ".join(["%s"] * len(chunk))
                rows = connection.execute(
                    "SELECT i.*, f.last_success_at AS feed_refreshed_at"  # noqa: S608 - only %s placeholders are interpolated
                    " FROM threat_intel_iocs i"
                    " LEFT JOIN threat_intel_feeds f ON f.source = i.source"
                    f" WHERE i.ioc_type = %s AND i.value IN ({marks})"
                    " ORDER BY i.source, i.value",
                    (ioc_type, *chunk),
                ).fetchall()
                found.extend(
                    CachedIoc(
                        source=row["source"],
                        ioc_type=row["ioc_type"],
                        value=row["value"],
                        first_seen=_parse(row["first_seen"]),
                        fetched_at=datetime.fromisoformat(row["fetched_at"]),
                        malware=row["malware"],
                        confidence=row["confidence"],
                        feed_refreshed_at=_parse(row["feed_refreshed_at"]),
                    )
                    for row in rows
                )
        return found
