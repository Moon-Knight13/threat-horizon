"""Personal profile loader and validator for local profile.yaml (FR-24)."""

from __future__ import annotations

import logging
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from pydantic import AliasChoices, BaseModel, Field

logger = logging.getLogger(__name__)

DEFAULT_PROFILE_PATHS: tuple[Path, ...] = (
    Path("profile.yaml"),
    Path.home() / ".threat-horizon" / "profile.yaml",
)


class ProfileLocation(BaseModel):
    """Optional geographic location in personal profile."""

    country: str | None = None
    region: str | None = None


class PersonalProfile(BaseModel):
    """Local personal relevance profile schema (never transmitted externally)."""

    sectors: list[str] = Field(default_factory=list)
    technologies: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("technologies", "tech_stack"),
    )
    homelab: list[str] = Field(default_factory=list)
    organisations: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("organisations", "organizations"),
    )
    skills: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("skills", "career_keywords"),
    )
    location: ProfileLocation | None = None


def load_profile(path: Path | str | None = None) -> PersonalProfile | None:
    """Load and validate profile.yaml, returning None if no profile file exists."""
    candidate_paths = (Path(path),) if path is not None else DEFAULT_PROFILE_PATHS

    resolved: Path | None = None
    for candidate in candidate_paths:
        if candidate.is_file():
            resolved = candidate
            break

    if resolved is None:
        return None

    raw_text = resolved.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    if data is None:
        return PersonalProfile()
    if not isinstance(data, dict):
        msg = f"Expected mapping in profile YAML at {resolved}"
        logger.warning(msg)
        raise ValueError(msg)

    return PersonalProfile.model_validate(data)


__all__ = ["PersonalProfile", "ProfileLocation", "load_profile"]
