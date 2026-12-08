"""Theme definitions and space resolution for the Threat Horizon dashboard (Story 7.1)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum


class SpaceName(StrEnum):
    """Supported dashboard perspectives."""

    PERSONAL = "personal"
    BUSINESS = "business"
    DEFENCE = "defence"


DEFAULT_SPACE = SpaceName.PERSONAL


@dataclass(frozen=True)
class SpaceTheme:
    """Visual and semantic configuration for a dashboard space."""

    space: SpaceName
    label: str
    accent_name: str
    accent_hex: str
    value_metric: str
    cluster_ranking: str
    pages: tuple[str, ...] = ("Overview", "Clusters", "I&W", "Detail", "Actions")


SPACE_THEMES: dict[SpaceName, SpaceTheme] = {
    SpaceName.PERSONAL: SpaceTheme(
        space=SpaceName.PERSONAL,
        label="Personal",
        accent_name="cyan",
        accent_hex="#06B6D4",
        value_metric="Opportunity + personal risk",
        cluster_ranking="Personal relevance score (profile match)",
    ),
    SpaceName.BUSINESS: SpaceTheme(
        space=SpaceName.BUSINESS,
        label="Business",
        accent_name="purple",
        accent_hex="#9333EA",
        value_metric="GBP £ financial impact",
        cluster_ranking="Financial exposure (£ estimate)",
    ),
    SpaceName.DEFENCE: SpaceTheme(
        space=SpaceName.DEFENCE,
        label="Defence",
        accent_name="red",
        accent_hex="#EF4444",
        value_metric="Imposed cost on adversary",
        cluster_ranking="Strategic risk + attribution confidence",
    ),
}


def resolve_space(raw_space: str | Sequence[str] | None) -> SpaceName:
    """Normalise a query parameter value into a valid SpaceName, defaulting to personal."""
    if raw_space is None:
        return DEFAULT_SPACE

    if isinstance(raw_space, Sequence) and not isinstance(raw_space, str):
        candidate = raw_space[0] if raw_space else None
    else:
        candidate = raw_space
    if not isinstance(candidate, str):
        return DEFAULT_SPACE

    normalised = candidate.strip().lower()
    if not normalised:
        return DEFAULT_SPACE

    try:
        return SpaceName(normalised)
    except ValueError:
        return DEFAULT_SPACE


def get_theme(space: SpaceName | str | None = None) -> SpaceTheme:
    """Return the SpaceTheme for a given space name (defaulting to Personal)."""
    resolved = space if isinstance(space, SpaceName) else resolve_space(space)
    return SPACE_THEMES[resolved]


def render_theme_css(theme: SpaceTheme) -> str:
    """Return CSS style block applying the active space's accent colour and card polish."""
    return (
        "<style>\n"
        f"/* Threat Horizon space: {theme.space.value} ({theme.accent_name}) */\n"
        ":root {\n"
        f"  --th-accent: {theme.accent_hex};\n"
        "  --th-surface: rgba(15, 23, 42, 0.55);\n"
        "  --th-border: rgba(148, 163, 184, 0.22);\n"
        "}\n"
        ".th-space-banner {\n"
        f"  border-left: 4px solid {theme.accent_hex};\n"
        "  background: var(--th-surface);\n"
        "  border-radius: 0.5rem;\n"
        "  padding: 0.75rem 1rem;\n"
        "  margin-bottom: 1rem;\n"
        "}\n"
        ".th-card {\n"
        "  background: var(--th-surface);\n"
        "  border: 1px solid var(--th-border);\n"
        "  border-radius: 0.5rem;\n"
        "  padding: 0.9rem 1rem;\n"
        "  margin-bottom: 0.75rem;\n"
        "}\n"
        ".th-badge {\n"
        "  display: inline-block;\n"
        "  padding: 0.2rem 0.6rem;\n"
        "  border-radius: 9999px;\n"
        "  font-size: 0.78rem;\n"
        "  font-weight: 600;\n"
        "  letter-spacing: 0.02em;\n"
        "  margin: 0.25rem 0 0.5rem 0;\n"
        "}\n"
        ".th-badge-live {\n"
        "  background: rgba(16, 185, 129, 0.18);\n"
        "  color: #34D399;\n"
        "  border: 1px solid rgba(16, 185, 129, 0.45);\n"
        "}\n"
        ".th-badge-fixture {\n"
        "  background: rgba(245, 158, 11, 0.16);\n"
        "  color: #FBBF24;\n"
        "  border: 1px solid rgba(245, 158, 11, 0.4);\n"
        "}\n"
        "[data-testid='stMetric'] {\n"
        "  background: var(--th-surface);\n"
        "  border: 1px solid var(--th-border);\n"
        "  border-radius: 0.5rem;\n"
        "  padding: 0.65rem 0.85rem;\n"
        "}\n"
        ".th-signal-strip {\n"
        "  background: var(--th-surface);\n"
        f"  border-left: 4px solid {theme.accent_hex};\n"
        "  border-top: 1px solid var(--th-border);\n"
        "  border-right: 1px solid var(--th-border);\n"
        "  border-bottom: 1px solid var(--th-border);\n"
        "  border-radius: 0.5rem;\n"
        "  padding: 0.85rem 1.1rem;\n"
        "  margin-bottom: 1rem;\n"
        "}\n"
        ".th-proof-card {\n"
        "  background: var(--th-surface);\n"
        "  border: 1px solid var(--th-border);\n"
        "  border-radius: 0.6rem;\n"
        "  padding: 1rem 1.15rem;\n"
        "  margin-bottom: 0.85rem;\n"
        "  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.22);\n"
        "}\n"
        ".th-grade-badge {\n"
        "  display: inline-block;\n"
        "  padding: 0.15rem 0.55rem;\n"
        "  border-radius: 9999px;\n"
        "  font-size: 0.74rem;\n"
        "  font-weight: 600;\n"
        "  margin-right: 0.35rem;\n"
        "}\n"
        ".th-grade-badge.grade-a {\n"
        "  background: rgba(16, 185, 129, 0.18);\n"
        "  color: #34D399;\n"
        "  border: 1px solid rgba(16, 185, 129, 0.45);\n"
        "}\n"
        ".th-grade-badge.grade-b {\n"
        "  background: rgba(56, 189, 248, 0.16);\n"
        "  color: #38BDF8;\n"
        "  border: 1px solid rgba(56, 189, 248, 0.42);\n"
        "}\n"
        ".th-grade-badge.grade-c {\n"
        "  background: rgba(245, 158, 11, 0.16);\n"
        "  color: #FBBF24;\n"
        "  border: 1px solid rgba(245, 158, 11, 0.4);\n"
        "}\n"
        "</style>"
    )
