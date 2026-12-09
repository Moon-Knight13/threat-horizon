"""Commander Strategic Aim & Theatre focus engine (US-V2-01)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

ClusterT = TypeVar("ClusterT")

THEATRES: dict[str, dict[str, Any]] = {
    "All Theatres": {
        "is_global": True,
        "terms": (),
        "bbox": None,
        "center": (48.0, 10.0),
        "zoom": 1.6,
    },
    "UK / Homeland": {
        "is_global": False,
        "terms": (
            "gb",
            "uk",
            "united kingdom",
            "britain",
            "england",
            "scotland",
            "wales",
            "northern ireland",
            "london",
            "belfast",
            "ncsc",
        ),
        "bbox": (49.5, 61.0, -8.5, 2.0),
        "center": (54.0, -2.5),
        "zoom": 4.6,
    },
    "Europe / NATO East": {
        "is_global": False,
        "terms": (
            "ee",
            "estonia",
            "tallinn",
            "pl",
            "poland",
            "warsaw",
            "lv",
            "latvia",
            "lt",
            "lithuania",
            "ua",
            "ukraine",
            "kyiv",
            "de",
            "germany",
            "fi",
            "finland",
            "ro",
            "romania",
            "nato",
            "baltic",
            "europe",
            "eu",
            "black sea",
        ),
        "bbox": (44.0, 70.0, 10.0, 40.5),
        "center": (53.5, 23.0),
        "zoom": 3.6,
    },
    "North America / Transatlantic": {
        "is_global": False,
        "terms": (
            "us",
            "usa",
            "united states",
            "ca",
            "canada",
            "ottawa",
            "washington",
            "cisa",
            "fbi",
            "nsa",
            "north america",
            "transatlantic",
            "norad",
        ),
        "bbox": (24.0, 72.0, -170.0, -50.0),
        "center": (42.0, -95.0),
        "zoom": 2.6,
    },
}

STRATEGIC_AIMS: dict[str, dict[str, Any]] = {
    "All-Domain Readiness": {
        "domains": frozenset(
            {"cyber", "info_ops", "financial", "geopolitical", "social", "government"}
        ),
        "keywords": ("readiness", "escalation", "hybrid", "multi-domain", "warning"),
    },
    "Force Protection": {
        "domains": frozenset({"geopolitical", "cyber", "info_ops", "government"}),
        "keywords": (
            "troop",
            "deployment",
            "base",
            "logistics",
            "corridor",
            "convoy",
            "force",
            "airspace",
            "maritime",
            "drone",
            "missile",
            "kinetic",
            "military",
        ),
    },
    "Civil Stability & Unrest": {
        "domains": frozenset({"social", "info_ops", "geopolitical"}),
        "keywords": (
            "protest",
            "unrest",
            "riot",
            "strike",
            "disinformation",
            "narrative",
            "election",
            "civil",
            "crowd",
            "demonstration",
        ),
    },
    "Cyber & Critical Infrastructure": {
        "domains": frozenset({"cyber", "government"}),
        "keywords": (
            "cve",
            "ransomware",
            "scada",
            "ics",
            "infrastructure",
            "grid",
            "telecom",
            "cyber",
            "exploit",
            "patch",
            "ddos",
            "energy",
            "malware",
            "vulnerability",
        ),
    },
}


@dataclass(frozen=True)
class AimFocusResult(Generic[ClusterT]):
    """Result of prioritising clusters for a Commander's Theatre and Strategic Aim."""

    ordered_clusters: list[ClusterT]
    local_match_count: int
    fallback_notice: str | None
    theatre: str = "All Theatres"
    aim: str = "All-Domain Readiness"


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _extract_confidence(cluster: Any) -> float:
    if isinstance(cluster, Mapping):
        if "confidence_pct" in cluster and isinstance(cluster["confidence_pct"], (int, float)):
            return max(0.0, min(1.0, float(cluster["confidence_pct"]) / 100.0))
        tri = cluster.get("triangulation")
        if tri is not None:
            conf = _field(tri, "confidence", 0.0)
            return max(0.0, min(1.0, float(conf)))
        raw_conf = cluster.get("confidence", 0.0)
        return max(0.0, min(1.0, float(raw_conf)))
    tri_obj = getattr(cluster, "triangulation", None)
    if tri_obj is not None:
        return max(0.0, min(1.0, float(getattr(tri_obj, "confidence", 0.0))))
    return 0.0


def _extract_domains(cluster: Any, linked_events: Sequence[Any]) -> set[str]:
    domains: set[str] = set()
    raw_domains = _field(cluster, "domains", None) or ()
    for dom in raw_domains:
        domains.add(str(getattr(dom, "value", dom)).strip().lower())

    for pill in _field(cluster, "domain_grade_pills", None) or ():
        dom_val = _field(pill, "domain", "")
        if dom_val:
            domains.add(str(dom_val).strip().lower())

    for ev in linked_events:
        dom = _field(ev, "domain", None)
        if dom is not None:
            domains.add(str(getattr(dom, "value", dom)).strip().lower())

    return {d for d in domains if d}


def _extract_text_and_geo(
    cluster: Any,
    linked_events: Sequence[Any],
) -> tuple[str, list[tuple[float, float]]]:
    parts: list[str] = []
    geo_points: list[tuple[float, float]] = []

    for key in ("title", "summary", "description", "country", "region", "theatre"):
        val = _field(cluster, key, None)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())

    for ent in _field(cluster, "entities", None) or ():
        ent_val = _field(ent, "value", None)
        if ent_val:
            parts.append(str(ent_val))

    for shared in _field(cluster, "shared_entities", None) or ():
        if shared:
            parts.append(str(shared))

    for ev in linked_events:
        for key in ("title", "summary", "source"):
            val = _field(ev, key, None)
            if isinstance(val, str) and val.strip():
                parts.append(val.strip())
        for ent in _field(ev, "entities", None) or ():
            ent_val = _field(ent, "value", None)
            if ent_val:
                parts.append(str(ent_val))
        loc = _field(ev, "location", None)
        if loc is not None:
            for loc_key in ("country", "country_code", "label", "region"):
                loc_val = _field(loc, loc_key, None)
                if isinstance(loc_val, str) and loc_val.strip():
                    parts.append(loc_val.strip())
            lat = _field(loc, "lat", None)
            lon = _field(loc, "lon", None)
            if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                geo_points.append((float(lat), float(lon)))
        meta = _field(ev, "metadata", None)
        if meta is not None:
            cc = _field(meta, "country_code", None)
            if isinstance(cc, str) and cc.strip():
                parts.append(cc.strip())

    return " ".join(parts).lower(), geo_points


def _matches_term(text_corpus: str, term: str) -> bool:
    return bool(re.search(rf"\b{re.escape(term.lower())}\b", text_corpus))


def _matches_theatre(
    theatre_cfg: Mapping[str, Any],
    text_corpus: str,
    geo_points: Sequence[tuple[float, float]],
) -> bool:
    if theatre_cfg.get("is_global"):
        return True

    terms: Sequence[str] = theatre_cfg.get("terms") or ()
    if any(_matches_term(text_corpus, term) for term in terms):
        return True

    bbox = theatre_cfg.get("bbox")
    if bbox is not None:
        min_lat, max_lat, min_lon, max_lon = bbox
        for lat, lon in geo_points:
            if min_lat <= lat <= max_lat and min_lon <= lon <= max_lon:
                return True

    return False


def _score_aim_alignment(
    aim_cfg: Mapping[str, Any],
    domains: set[str],
    text_corpus: str,
) -> float:
    target_domains: frozenset[str] = aim_cfg.get("domains") or frozenset()
    keywords: Sequence[str] = aim_cfg.get("keywords") or ()

    if domains and target_domains:
        matched_domains = len(domains & target_domains)
        domain_score = matched_domains / len(domains)
    else:
        domain_score = 0.0

    matched_keywords = sum(1 for kw in keywords if _matches_term(text_corpus, kw))
    keyword_score = min(1.0, matched_keywords / 3.0) if keywords else 0.0

    return round(0.7 * domain_score + 0.3 * keyword_score, 4)


def prioritise_clusters_for_aim(
    clusters: Sequence[ClusterT],
    theatre: str = "All Theatres",
    aim: str = "All-Domain Readiness",
    *,
    events: Sequence[Any] | None = None,
) -> AimFocusResult[ClusterT]:
    """Order clusters for a Commander's Theatre & Strategic Aim with honest fallback."""
    resolved_theatre = theatre if theatre in THEATRES else "All Theatres"
    resolved_aim = aim if aim in STRATEGIC_AIMS else "All-Domain Readiness"

    theatre_cfg = THEATRES[resolved_theatre]
    aim_cfg = STRATEGIC_AIMS[resolved_aim]

    events_by_id: dict[str, Any] = {}
    for ev in events or ():
        ev_id = _field(ev, "id", None)
        if ev_id:
            events_by_id[str(ev_id)] = ev

    local_scored: list[tuple[float, float, int, ClusterT]] = []
    global_scored: list[tuple[float, float, ClusterT]] = []

    for cluster in clusters:
        event_ids = _field(cluster, "events", None) or ()
        linked_events = [
            events_by_id[str(eid)] for eid in event_ids if str(eid) in events_by_id
        ]
        confidence = _extract_confidence(cluster)
        domains = _extract_domains(cluster, linked_events)
        text_corpus, geo_points = _extract_text_and_geo(cluster, linked_events)
        aim_score = _score_aim_alignment(aim_cfg, domains, text_corpus)

        if _matches_theatre(theatre_cfg, text_corpus, geo_points):
            priority = 0.55 * aim_score + 0.45 * confidence
            local_scored.append((priority, confidence, len(domains), cluster))
        else:
            global_scored.append((confidence, aim_score, cluster))

    local_scored.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    global_scored.sort(key=lambda item: (item[0], item[1]), reverse=True)

    local_clusters = [item[3] for item in local_scored]
    non_local_clusters = [item[2] for item in global_scored]
    local_match_count = len(local_clusters)

    if theatre_cfg.get("is_global"):
        return AimFocusResult(
            ordered_clusters=local_clusters,
            local_match_count=local_match_count,
            fallback_notice=None,
            theatre=resolved_theatre,
            aim=resolved_aim,
        )

    ordered = local_clusters + non_local_clusters
    fallback_notice: str | None = None
    if local_match_count < 3:
        top_slots = min(3, len(ordered))
        filled_from_global = max(0, top_slots - local_match_count)
        if filled_from_global > 0:
            fallback_notice = (
                f"Only {local_match_count}/3 threats matched '{resolved_theatre}' locally — "
                f"showing {local_match_count} local match(es) first and "
                f"{filled_from_global} highest-confidence adjacent/global signal(s) in Top 3."
            )
        else:
            fallback_notice = (
                f"Only {local_match_count}/3 threats matched '{resolved_theatre}' locally; "
                "no additional adjacent/global signals available."
            )

    return AimFocusResult(
        ordered_clusters=ordered,
        local_match_count=local_match_count,
        fallback_notice=fallback_notice,
        theatre=resolved_theatre,
        aim=resolved_aim,
    )


__all__ = [
    "AimFocusResult",
    "STRATEGIC_AIMS",
    "THEATRES",
    "prioritise_clusters_for_aim",
]
