"""The demo seed loads only the synthetic data the repository ships."""

from collections.abc import Callable
from pathlib import Path

import pytest
from psycopg.rows import DictRow

from app import seed
from app.core.config import Settings
from app.core.db import get_pool


@pytest.fixture
def settings(make_settings: Callable[..., Settings]) -> Settings:
    return make_settings()


def _rows(settings: Settings) -> list[DictRow]:
    with get_pool(settings.database_url).connection() as connection:
        return connection.execute("SELECT * FROM alerts").fetchall()


def test_seed_stores_only_alerts_labelled_as_demo(settings: Settings) -> None:
    from_log, from_flows, from_emails = seed.seed(settings)

    rows = _rows(settings)
    assert from_log > 0
    assert from_flows > 0
    assert from_emails > 0
    assert len(rows) == from_log + from_flows + from_emails
    assert all(row["demo"] is True for row in rows)


def test_seed_is_repeatable(settings: Settings) -> None:
    seed.seed(settings)
    first = len(_rows(settings))

    seed.seed(settings)

    assert len(_rows(settings)) == first


def test_seed_uses_the_shipped_blocklist_not_the_configured_one(
    tmp_path: Path, make_settings: Callable[..., Settings]
) -> None:
    elsewhere = tmp_path / "other-lists"
    elsewhere.mkdir()
    (elsewhere / "bad_ips.txt").write_text("198.51.100.0/24\n", encoding="utf-8")
    settings = make_settings(blocklist_dir=elsewhere)

    seed.seed(settings)

    sources = " ".join(row["source"] for row in _rows(settings))
    assert "203.0.113.45" in sources


def test_seed_reads_nothing_from_the_data_directory() -> None:
    sources = [seed.DEMO_LOG, seed.DEMO_BLOCKLISTS, seed.DEMO_EMAILS]
    assert all(seed.SAMPLES_DIR in path.parents for path in sources)


def test_seed_reports_missing_models_instead_of_crashing(
    tmp_path: Path, make_settings: Callable[..., Settings]
) -> None:
    settings = make_settings(model_dir=tmp_path / "no-model")

    with pytest.raises(seed.ModelUnavailableError):
        seed.seed(settings)


def test_seed_makes_a_labelled_demo_intel_match_appear(settings: Settings) -> None:
    seed.seed(settings)

    with get_pool(settings.database_url).connection() as connection:
        source = connection.execute("SELECT source FROM threat_intel_iocs").fetchall()
        evidence = [
            row["evidence"]
            for row in connection.execute(
                "SELECT evidence FROM alerts WHERE source = %s", (seed.DEMO_INTEL_ADDRESS,)
            )
        ]
    assert [row["source"] for row in source] == ["demo_seed"]
    assert len(evidence) == 1
    assert "threat_intel_match" in evidence[0]
    assert "Demo threat-intel entry (synthetic, not a real feed)" in evidence[0]
    assert "demo-only" in evidence[0]


def test_seeding_again_keeps_one_demo_intel_entry(settings: Settings) -> None:
    seed.seed(settings)
    seed.seed(settings)

    with get_pool(settings.database_url).connection() as connection:
        count = connection.execute("SELECT COUNT(*) AS n FROM threat_intel_iocs").fetchone()["n"]
    assert count == 1


def _phishing_rows(settings: Settings) -> list[DictRow]:
    with get_pool(settings.database_url).connection() as connection:
        return connection.execute(
            "SELECT * FROM alerts WHERE category = 'phishing' ORDER BY id"
        ).fetchall()


def test_seed_stores_the_obvious_and_borderline_phish_but_not_the_clean_email(
    settings: Settings,
) -> None:
    seed.seed(settings)

    rows = _phishing_rows(settings)
    by_severity = {row["severity"]: row for row in rows}
    assert sorted(by_severity) == ["critical", "low"]
    assert all(row["demo"] is True for row in rows)
    assert "Dana Rivera" not in " ".join(row["source"] + row["title"] for row in rows)
    assert len(list(seed.DEMO_EMAILS.glob("*.eml"))) == 3


def test_seeded_obvious_phish_carries_the_demo_intel_match(settings: Settings) -> None:
    seed.seed(settings)

    critical = next(row for row in _phishing_rows(settings) if row["severity"] == "critical")
    assert "threat_intel_match" in critical["evidence"]
    assert "demo-only" in critical["evidence"]


def test_seed_reports_a_missing_phishing_model_instead_of_crashing(
    tmp_path: Path, make_settings: Callable[..., Settings]
) -> None:
    settings = make_settings(phishing_model_dir=tmp_path / "no-model")

    with pytest.raises(seed.ModelUnavailableError):
        seed.seed(settings)
