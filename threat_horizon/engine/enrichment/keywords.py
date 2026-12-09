"""Keyword-based entity extractors for the MUST-tier enrichment pipeline (FR-04)."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from threat_horizon.engine.paths import resolve_data_path
from threat_horizon.models.event import Entity, UnifiedEvent


def _resolve_frameworks_dir() -> Path:
    """Resolve the enrichment frameworks directory across editable and installed layouts."""
    return resolve_data_path("frameworks", anchor=Path(__file__), parents_up=3)


FRAMEWORKS_DIR = _resolve_frameworks_dir()

_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# Complete official ISO 3166-1 alpha-2 country code set (249 assigned codes).
ISO_3166_ALPHA2: frozenset[str] = frozenset(
    {
        "AD",
        "AE",
        "AF",
        "AG",
        "AI",
        "AL",
        "AM",
        "AO",
        "AQ",
        "AR",
        "AS",
        "AT",
        "AU",
        "AW",
        "AX",
        "AZ",
        "BA",
        "BB",
        "BD",
        "BE",
        "BF",
        "BG",
        "BH",
        "BI",
        "BJ",
        "BL",
        "BM",
        "BN",
        "BO",
        "BQ",
        "BR",
        "BS",
        "BT",
        "BV",
        "BW",
        "BY",
        "BZ",
        "CA",
        "CC",
        "CD",
        "CF",
        "CG",
        "CH",
        "CI",
        "CK",
        "CL",
        "CM",
        "CN",
        "CO",
        "CR",
        "CU",
        "CV",
        "CW",
        "CX",
        "CY",
        "CZ",
        "DE",
        "DJ",
        "DK",
        "DM",
        "DO",
        "DZ",
        "EC",
        "EE",
        "EG",
        "EH",
        "ER",
        "ES",
        "ET",
        "FI",
        "FJ",
        "FK",
        "FM",
        "FO",
        "FR",
        "GA",
        "GB",
        "GD",
        "GE",
        "GF",
        "GG",
        "GH",
        "GI",
        "GL",
        "GM",
        "GN",
        "GP",
        "GQ",
        "GR",
        "GS",
        "GT",
        "GU",
        "GW",
        "GY",
        "HK",
        "HM",
        "HN",
        "HR",
        "HT",
        "HU",
        "ID",
        "IE",
        "IL",
        "IM",
        "IN",
        "IO",
        "IQ",
        "IR",
        "IS",
        "IT",
        "JE",
        "JM",
        "JO",
        "JP",
        "KE",
        "KG",
        "KH",
        "KI",
        "KM",
        "KN",
        "KP",
        "KR",
        "KW",
        "KY",
        "KZ",
        "LA",
        "LB",
        "LC",
        "LI",
        "LK",
        "LR",
        "LS",
        "LT",
        "LU",
        "LV",
        "LY",
        "MA",
        "MC",
        "MD",
        "ME",
        "MF",
        "MG",
        "MH",
        "MK",
        "ML",
        "MM",
        "MN",
        "MO",
        "MP",
        "MQ",
        "MR",
        "MS",
        "MT",
        "MU",
        "MV",
        "MW",
        "MX",
        "MY",
        "MZ",
        "NA",
        "NC",
        "NE",
        "NF",
        "NG",
        "NI",
        "NL",
        "NO",
        "NP",
        "NR",
        "NU",
        "NZ",
        "OM",
        "PA",
        "PE",
        "PF",
        "PG",
        "PH",
        "PK",
        "PL",
        "PM",
        "PN",
        "PR",
        "PS",
        "PT",
        "PW",
        "PY",
        "QA",
        "RE",
        "RO",
        "RS",
        "RU",
        "RW",
        "SA",
        "SB",
        "SC",
        "SD",
        "SE",
        "SG",
        "SH",
        "SI",
        "SJ",
        "SK",
        "SL",
        "SM",
        "SN",
        "SO",
        "SR",
        "SS",
        "ST",
        "SV",
        "SX",
        "SY",
        "SZ",
        "TC",
        "TD",
        "TF",
        "TG",
        "TH",
        "TJ",
        "TK",
        "TL",
        "TM",
        "TN",
        "TO",
        "TR",
        "TT",
        "TV",
        "TW",
        "TZ",
        "UA",
        "UG",
        "UM",
        "US",
        "UY",
        "UZ",
        "VA",
        "VC",
        "VE",
        "VG",
        "VI",
        "VN",
        "VU",
        "WF",
        "WS",
        "YE",
        "YT",
        "ZA",
        "ZM",
        "ZW",
    }
)

# Common structured aliases (ISO alpha-3 / UK) normalised to ISO 3166-1 alpha-2.
_STRUCTURED_COUNTRY_ALIASES: dict[str, str] = {
    "UK": "GB",
    "GBR": "GB",
    "USA": "US",
    "DEU": "DE",
    "FRA": "FR",
    "UKR": "UA",
    "RUS": "RU",
    "CHN": "CN",
    "AUS": "AU",
    "CAN": "CA",
    "JPN": "JP",
    "KOR": "KR",
    "PRK": "KP",
    "IRN": "IR",
    "ISR": "IL",
    "TWN": "TW",
    "IND": "IN",
    "NLD": "NL",
    "POL": "PL",
}

# Unambiguous country names matched in free text -> ISO 3166-1 alpha-2 code.
_COUNTRY_NAMES: dict[str, str] = {
    "united states": "US",
    "united kingdom": "GB",
    "great britain": "GB",
    "ukraine": "UA",
    "russia": "RU",
    "russian federation": "RU",
    "china": "CN",
    "germany": "DE",
    "france": "FR",
    "australia": "AU",
    "canada": "CA",
    "japan": "JP",
    "iran": "IR",
    "north korea": "KP",
    "south korea": "KR",
    "israel": "IL",
    "taiwan": "TW",
    "india": "IN",
    "brazil": "BR",
    "netherlands": "NL",
    "poland": "PL",
    "sweden": "SE",
    "finland": "FI",
    "norway": "NO",
    "denmark": "DK",
    "estonia": "EE",
    "latvia": "LV",
    "lithuania": "LT",
    "romania": "RO",
    "italy": "IT",
    "spain": "ES",
    "switzerland": "CH",
    "belgium": "BE",
    "austria": "AT",
    "ireland": "IE",
    "singapore": "SG",
    "new zealand": "NZ",
    "south africa": "ZA",
    "saudi arabia": "SA",
    "united arab emirates": "AE",
    "mexico": "MX",
}


def _normalise_whitespace(value: str) -> str:
    return " ".join(value.split())


def _phrase_to_regex(phrase: str) -> str:
    """Escape a phrase while allowing flexible whitespace between words."""
    tokens = [re.escape(part) for part in phrase.split()]
    return r"\s+".join(tokens)


@lru_cache(maxsize=1)
def _load_country_matcher() -> tuple[re.Pattern[str], dict[str, str]]:
    mapping = {_normalise_whitespace(k).lower(): v for k, v in _COUNTRY_NAMES.items()}
    ordered = sorted(mapping.keys(), key=len, reverse=True)
    alternation = "|".join(_phrase_to_regex(name) for name in ordered)
    pattern = re.compile(rf"(?<![A-Za-z0-9_])(?:{alternation})(?![A-Za-z0-9_])", re.IGNORECASE)
    return pattern, mapping


@lru_cache(maxsize=1)
def _load_org_matcher() -> tuple[re.Pattern[str], dict[str, str]]:
    frameworks_dir = FRAMEWORKS_DIR if FRAMEWORKS_DIR.exists() else _resolve_frameworks_dir()
    org_path = frameworks_dir / "org_names.json"
    raw_orgs: list[str] = json.loads(org_path.read_text(encoding="utf-8"))
    mapping: dict[str, str] = {}
    for org in raw_orgs:
        cleaned = _normalise_whitespace(org.strip())
        if cleaned:
            mapping[cleaned.lower()] = cleaned
    ordered = sorted(mapping.keys(), key=len, reverse=True)
    alternation = "|".join(_phrase_to_regex(name) for name in ordered)
    pattern = re.compile(rf"(?<![A-Za-z0-9_])(?:{alternation})(?![A-Za-z0-9_])", re.IGNORECASE)
    return pattern, mapping


@lru_cache(maxsize=1)
def _load_sector_matcher() -> tuple[re.Pattern[str], dict[str, str]]:
    frameworks_dir = FRAMEWORKS_DIR if FRAMEWORKS_DIR.exists() else _resolve_frameworks_dir()
    sector_path = frameworks_dir / "sector_keywords.json"
    raw_sectors: dict[str, list[str]] | list[str] = json.loads(
        sector_path.read_text(encoding="utf-8")
    )
    mapping: dict[str, str] = {}
    if isinstance(raw_sectors, dict):
        for canonical, variants in raw_sectors.items():
            canon_clean = canonical.strip().lower()
            if not canon_clean:
                continue
            mapping[_normalise_whitespace(canon_clean)] = canon_clean
            for variant in variants:
                var_clean = _normalise_whitespace(variant.strip().lower())
                if var_clean:
                    mapping[var_clean] = canon_clean
    else:
        for sector in raw_sectors:
            canon_clean = sector.strip().lower()
            if canon_clean:
                mapping[_normalise_whitespace(canon_clean)] = canon_clean
                if "_" in canon_clean:
                    mapping[_normalise_whitespace(canon_clean.replace("_", " "))] = canon_clean

    ordered = sorted(mapping.keys(), key=len, reverse=True)
    alternation = "|".join(_phrase_to_regex(term) for term in ordered)
    pattern = re.compile(rf"(?<![A-Za-z0-9_])(?:{alternation})(?![A-Za-z0-9_])", re.IGNORECASE)
    return pattern, mapping


def _resolve_country_code(raw_code: str | None) -> str | None:
    if not raw_code:
        return None
    candidate = raw_code.strip().upper()
    if candidate in ISO_3166_ALPHA2:
        return candidate
    return _STRUCTURED_COUNTRY_ALIASES.get(candidate)


def extract_cves(text: str) -> list[Entity]:
    """Extract normalised uppercase CVE identifiers from text."""
    if not text:
        return []
    seen: set[str] = set()
    entities: list[Entity] = []
    for match in _CVE_PATTERN.finditer(text):
        cve_id = match.group(0).upper()
        if cve_id not in seen:
            seen.add(cve_id)
            entities.append(Entity(type="cve", value=cve_id, source="keyword_regex"))
    return entities


def extract_countries(event: UnifiedEvent) -> list[Entity]:
    """Extract ISO 3166-1 alpha-2 country entities from structured fields and text."""
    seen: set[str] = set()
    entities: list[Entity] = []

    def _add(code: str | None) -> None:
        if code and code not in seen:
            seen.add(code)
            entities.append(Entity(type="country", value=code, source="keyword_country"))

    if event.metadata is not None:
        _add(_resolve_country_code(event.metadata.country_code))

    if event.location is not None:
        _add(_resolve_country_code(event.location.country_code))

    text = f"{event.title or ''} {event.summary or ''}".strip()
    if text:
        pattern, mapping = _load_country_matcher()
        for match in pattern.finditer(text):
            key = _normalise_whitespace(match.group(0)).lower()
            _add(mapping.get(key))

    return entities


def extract_orgs(text: str) -> list[Entity]:
    """Extract known organisation names using word-boundary matching."""
    if not text:
        return []
    pattern, mapping = _load_org_matcher()
    seen: set[str] = set()
    entities: list[Entity] = []
    for match in pattern.finditer(text):
        key = _normalise_whitespace(match.group(0)).lower()
        canonical = mapping.get(key)
        if canonical and canonical.lower() not in seen:
            seen.add(canonical.lower())
            entities.append(Entity(type="org", value=canonical, source="keyword_org"))
    return entities


def extract_sectors(text: str) -> list[Entity]:
    """Extract canonical sector tags using word-boundary matching."""
    if not text:
        return []
    pattern, mapping = _load_sector_matcher()
    seen: set[str] = set()
    entities: list[Entity] = []
    for match in pattern.finditer(text):
        key = _normalise_whitespace(match.group(0)).lower()
        canonical = mapping.get(key)
        if canonical and canonical not in seen:
            seen.add(canonical)
            entities.append(Entity(type="sector", value=canonical, source="keyword_sector"))
    return entities
