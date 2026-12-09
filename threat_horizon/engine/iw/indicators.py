"""Grabo I&W indicator catalog loading, validation, and decay logic (Story 4.2 / FR-23)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from threat_horizon.engine.paths import resolve_data_path
from threat_horizon.models.cluster import GraboWarning


def _resolve_default_catalog_path() -> Path:
    """Resolve the Grabo I&W catalog JSON across editable and installed layouts."""
    return resolve_data_path(
        "indicators",
        "grabo_iw.json",
        anchor=Path(__file__),
        parents_up=3,
    )


DEFAULT_CATALOG_PATH = _resolve_default_catalog_path()


def _normalize_ts(ts: datetime) -> datetime:
    """Ensure datetime is timezone-aware (defaulting naive timestamps to UTC)."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


class IndicatorThreshold(BaseModel):
    """Activation threshold definition for a Grabo I&W indicator."""

    model_config = ConfigDict(extra="allow")

    type: str = Field(..., min_length=1)
    metric: str | None = None
    op: str | None = None
    value: float | None = None
    conditions: list[dict[str, Any]] = Field(default_factory=list)
    description: str = ""


class IndicatorDefinition(BaseModel):
    """Single Grabo I&W indicator definition from grabo_iw.json."""

    id: str = Field(..., min_length=1)
    domain: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    data_sources: list[str] = Field(default_factory=list)
    threshold: IndicatorThreshold
    weight: float = Field(..., ge=0.0)
    decay_hours: int = Field(..., ge=1)
    observability: Literal["observable", "partial", "latent"]


class IndicatorCatalog(BaseModel):
    """Full Grabo I&W indicator catalog loaded once per evaluation cycle."""

    version: str = Field(..., min_length=1)
    description: str = ""
    domains: list[str] = Field(default_factory=list)
    indicators: list[IndicatorDefinition] = Field(default_factory=list)

    def observable_indicators(self) -> list[IndicatorDefinition]:
        """Return indicators marked as observable with current data sources."""
        return [ind for ind in self.indicators if ind.observability == "observable"]


def load_catalog(path: Path | str | None = None) -> IndicatorCatalog:
    """Load and validate the Grabo I&W catalog JSON from disk."""
    if path is not None:
        target = Path(path)
    elif DEFAULT_CATALOG_PATH.exists():
        target = DEFAULT_CATALOG_PATH
    else:
        target = _resolve_default_catalog_path()
    raw = json.loads(target.read_text(encoding="utf-8"))
    return IndicatorCatalog.model_validate(raw)


def is_decayed(warning: GraboWarning, now: datetime) -> bool:
    """Return True if a warning's decay timer has elapsed at ``now``."""
    elapsed = _normalize_ts(now) - _normalize_ts(warning.fired_at)
    return elapsed >= timedelta(hours=warning.decay_hours)


def apply_decay(
    warnings: Sequence[GraboWarning],
    now: datetime,
) -> list[GraboWarning]:
    """Transition expired firing warnings to ``decayed`` status."""
    updated: list[GraboWarning] = []
    for warning in warnings:
        if warning.status == "firing" and is_decayed(warning, now):
            updated.append(warning.model_copy(update={"status": "decayed"}))
        else:
            updated.append(warning.model_copy())
    return updated


__all__ = [
    "DEFAULT_CATALOG_PATH",
    "IndicatorCatalog",
    "IndicatorDefinition",
    "IndicatorThreshold",
    "apply_decay",
    "is_decayed",
    "load_catalog",
]
