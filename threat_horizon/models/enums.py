"""Core enumerations for Threat Horizon schema models."""

from __future__ import annotations

from enum import StrEnum


class SourceGrade(StrEnum):
    """Authoritativeness grade of an intelligence source."""

    A = "A"
    B = "B"
    C = "C"

    @property
    def weight(self) -> float:
        """Return default triangulation weight for this source grade."""
        weights = {
            SourceGrade.A: 1.0,
            SourceGrade.B: 0.7,
            SourceGrade.C: 0.4,
        }
        return weights[self]


class Domain(StrEnum):
    """Intelligence aggregation domains."""

    CYBER = "cyber"
    INFO_OPS = "info_ops"
    FINANCIAL = "financial"
    GEOPOLITICAL = "geopolitical"
    SOCIAL = "social"
    GOVERNMENT = "government"
    CAREER = "career"


class WarningLevel(StrEnum):
    """Grabo I&W escalation levels."""

    ROUTINE = "ROUTINE"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
