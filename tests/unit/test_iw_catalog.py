"""Unit tests for the Grabo I&W indicator catalog (data/indicators/grabo_iw.json)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

CATALOG_PATH = Path(__file__).resolve().parents[2] / "data" / "indicators" / "grabo_iw.json"

REQUIRED_INDICATOR_FIELDS = {
    "id",
    "domain",
    "description",
    "data_sources",
    "threshold",
    "weight",
    "decay_hours",
    "observability",
}

EXPECTED_DOMAIN_COUNTS = {
    "political": 22,
    "economic": 18,
    "cyber": 25,
    "information": 20,
    "civil_defense": 19,
    "critical_infrastructure": 19,
}

VALID_OBSERVABILITY = {"observable", "partial", "latent"}

MVP_SOURCES = {
    "nvd",
    "cisa_kev",
    "gdelt_events",
    "gdelt_gkg",
    "hackernews",
    "gov_cert",
}


@pytest.fixture(scope="module")
def catalog() -> dict[str, object]:
    """Load the Grabo I&W catalog JSON."""
    assert CATALOG_PATH.exists(), f"Missing catalog file: {CATALOG_PATH}"
    with CATALOG_PATH.open(encoding="utf-8") as fh:
        data: dict[str, object] = json.load(fh)
    return data


@pytest.mark.unit
def test_catalog_has_version_string(catalog: dict[str, object]) -> None:
    """Catalog root includes a non-empty version string for change tracking."""
    assert "version" in catalog
    version = catalog["version"]
    assert isinstance(version, str)
    assert len(version.strip()) > 0


@pytest.mark.unit
def test_catalog_contains_123_indicators(catalog: dict[str, object]) -> None:
    """Catalog contains all 123 Grabo indicators."""
    indicators = catalog.get("indicators")
    assert isinstance(indicators, list)
    assert len(indicators) == 123


@pytest.mark.unit
def test_indicator_required_fields_and_types(catalog: dict[str, object]) -> None:
    """Every indicator has all required fields with valid types and ranges."""
    indicators = catalog["indicators"]
    assert isinstance(indicators, list)

    seen_ids: set[str] = set()
    for item in indicators:
        assert isinstance(item, dict)
        missing = REQUIRED_INDICATOR_FIELDS - set(item.keys())
        assert not missing, f"Indicator {item.get('id')} missing fields: {missing}"

        ind_id = item["id"]
        assert isinstance(ind_id, str)
        assert len(ind_id) > 0
        assert ind_id not in seen_ids, f"Duplicate indicator id: {ind_id}"
        seen_ids.add(ind_id)

        assert item["domain"] in EXPECTED_DOMAIN_COUNTS
        assert isinstance(item["description"], str)
        assert len(item["description"].strip()) > 5

        sources = item["data_sources"]
        assert isinstance(sources, list)
        assert len(sources) >= 1
        assert all(isinstance(s, str) and len(s) > 0 for s in sources)

        threshold = item["threshold"]
        assert isinstance(threshold, dict)
        assert "type" in threshold

        weight = item["weight"]
        assert isinstance(weight, (int, float))
        assert 0.0 < float(weight) <= 1.0

        decay_hours = item["decay_hours"]
        assert isinstance(decay_hours, int)
        assert decay_hours >= 1

        observability = item["observability"]
        assert observability in VALID_OBSERVABILITY


@pytest.mark.unit
def test_domain_distribution_matches_grabo_spec(catalog: dict[str, object]) -> None:
    """Indicators are distributed across the 6 Grabo domains per spec."""
    indicators = catalog["indicators"]
    assert isinstance(indicators, list)

    counts: dict[str, int] = dict.fromkeys(EXPECTED_DOMAIN_COUNTS, 0)
    for item in indicators:
        assert isinstance(item, dict)
        domain = str(item["domain"])
        counts[domain] = counts.get(domain, 0) + 1

    assert counts == EXPECTED_DOMAIN_COUNTS


@pytest.mark.unit
def test_observability_distribution(catalog: dict[str, object]) -> None:
    """Observable indicators count is ~35, partial ~25, latent ~63."""
    indicators = catalog["indicators"]
    assert isinstance(indicators, list)

    observable = [
        i for i in indicators if isinstance(i, dict) and i["observability"] == "observable"
    ]
    partial = [i for i in indicators if isinstance(i, dict) and i["observability"] == "partial"]
    latent = [i for i in indicators if isinstance(i, dict) and i["observability"] == "latent"]

    assert 30 <= len(observable) <= 40, f"Expected ~35 observable, got {len(observable)}"
    assert 20 <= len(partial) <= 30, f"Expected ~25 partial, got {len(partial)}"
    assert 55 <= len(latent) <= 70, f"Expected ~63 latent, got {len(latent)}"

    # Observable indicators must be matchable by at least one MVP source
    for item in observable:
        sources = set(item["data_sources"])
        assert sources & MVP_SOURCES, (
            f"Observable indicator {item['id']} has no MVP data source: {sources}"
        )


@pytest.mark.unit
def test_known_spec_indicators_present(catalog: dict[str, object]) -> None:
    """Verify key reference indicators from TESTING.md exist with expected attributes."""
    indicators = catalog["indicators"]
    assert isinstance(indicators, list)
    by_id = {item["id"]: item for item in indicators if isinstance(item, dict)}

    assert "P-01" in by_id
    assert by_id["P-01"]["observability"] == "latent"

    assert "C-03" in by_id
    assert by_id["C-03"]["observability"] == "observable"
    assert "cisa_kev" in by_id["C-03"]["data_sources"]

    assert "C-07" in by_id
    assert by_id["C-07"]["decay_hours"] == 168
