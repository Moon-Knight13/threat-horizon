"""Event schema models for normalised intelligence ingestion (FR-01)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from threat_horizon.models.enums import Domain, SourceGrade


class Entity(BaseModel):
    """Normalised entity extracted from an event (never PII/person names)."""

    type: str = Field(..., min_length=1)
    value: str = Field(..., min_length=1)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    source: str | None = None


class GeoPoint(BaseModel):
    """Geographic coordinate for event map rendering."""

    lat: float = Field(..., ge=-90.0, le=90.0)
    lon: float = Field(..., ge=-180.0, le=180.0)
    country_code: str | None = None
    label: str | None = None


class EventFreshness(BaseModel):
    """Staleness and polling cadence metadata for an ingested event."""

    fetched_at: datetime
    source_lag: timedelta
    status: Literal["live", "stale", "fallback"]
    next_poll: datetime


class FrameworkMapping(BaseModel):
    """Security framework technique mapping (e.g. ATT&CK, DISARM, D3FEND)."""

    framework: str = Field(..., min_length=1)
    technique_id: str = Field(..., min_length=1)
    technique_name: str | None = None
    tactic: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class EventMetadata(BaseModel):
    """Structured source-specific metadata with forward-compatible extras."""

    model_config = ConfigDict(extra="allow")

    external_id: str | None = None
    kev_listed: bool | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    goldstein_scale: float | None = None
    cameo_code: str | None = None
    country_code: str | None = None
    themes: list[str] = Field(default_factory=list)
    tone: float | None = None
    score: int | None = None
    skills: list[str] = Field(default_factory=list)
    sector: str | None = None
    company: str | None = None
    role: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)


class UnifiedEvent(BaseModel):
    """Canonical normalised intelligence event across all source adapters."""

    id: str = Field(..., min_length=1)
    source: str = Field(..., min_length=1)
    source_grade: SourceGrade
    domain: Domain
    event_type: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1, max_length=500)
    url: str | None = None
    entities: list[Entity] = Field(default_factory=list)
    location: GeoPoint | None = None
    timestamp: datetime
    ingested_at: datetime
    freshness: EventFreshness
    raw_data: dict[str, Any] = Field(default_factory=dict)
    frameworks: list[FrameworkMapping] = Field(default_factory=list)
    metadata: EventMetadata = Field(default_factory=EventMetadata)
