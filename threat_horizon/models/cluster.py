"""Cluster, triangulation, I&W warning, and personal relevance models."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import Entity


class TriangulationScore(BaseModel):
    """Multi-source confidence and contradiction scoring for a cluster."""

    source_independence: float = Field(..., ge=0.0, le=1.0)
    domain_spread: float = Field(..., ge=0.0, le=1.0)
    temporal_coherence: float = Field(..., ge=0.0, le=1.0)
    contradiction_bonus: float = Field(..., ge=0.0, le=1.0)
    grade_weight: float = Field(..., ge=0.0, le=1.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    importance: Literal["routine", "elevated", "high", "critical"]
    analyst_review: bool = False


class PersonalRelevance(BaseModel):
    """Personal space relevance evaluation against local profile.yaml."""

    affected_sectors: list[str] = Field(default_factory=list)
    affected_skills: list[str] = Field(default_factory=list)
    career_signal: str | None = None
    homelab_risk: str | None = None
    tech_exposure: list[str] = Field(default_factory=list)
    action_items: list[str] = Field(default_factory=list)


class GraboWarning(BaseModel):
    """Grabo I&W indicator evaluation output attached to a cluster."""

    indicator_id: str = Field(..., min_length=1)
    domain: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    level: WarningLevel
    weight: float = Field(..., ge=0.0)
    status: Literal["firing", "decayed", "latent", "inactive"] = "firing"
    fired_at: datetime
    decay_hours: int = Field(default=168, ge=1)
    evidence_event_ids: list[str] = Field(default_factory=list)


class ThreatCluster(BaseModel):
    """Correlated group of UnifiedEvents with triangulation and I&W state."""

    id: str = Field(..., min_length=1)
    events: list[str] = Field(default_factory=list)
    entities: list[Entity] = Field(default_factory=list)
    domains: list[Domain] = Field(default_factory=list)
    triangulation: TriangulationScore
    warnings: list[GraboWarning] = Field(default_factory=list)
    warning_level: WarningLevel = WarningLevel.ROUTINE
    personal: PersonalRelevance | None = None
    created_at: datetime
    updated_at: datetime


__all__ = [
    "GraboWarning",
    "PersonalRelevance",
    "ThreatCluster",
    "TriangulationScore",
    "WarningLevel",
]
