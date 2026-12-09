"""Data directory path resolution for editable checkouts and installed packages."""

from __future__ import annotations

from pathlib import Path

_DOCKER_DATA_DIR = Path("/app/data")


def resolve_data_path(
    *parts: str,
    anchor: Path,
    parents_up: int,
) -> Path:
    """Resolve a path under ``data/`` for editable checkouts and Docker installs.

    Fallback order:
    (a) ``anchor.resolve().parents[parents_up] / "data" / ...`` if it exists
    (b) ``Path.cwd() / "data" / ...`` if it exists
    (c) ``Path("/app/data") / ...`` if it exists
    (d) candidate (a) so downstream FileNotFoundError messages remain clear.
    """
    repo_candidate = anchor.resolve().parents[parents_up].joinpath("data", *parts)
    if repo_candidate.exists():
        return repo_candidate

    cwd_candidate = Path.cwd().joinpath("data", *parts)
    if cwd_candidate.exists():
        return cwd_candidate

    app_candidate = _DOCKER_DATA_DIR.joinpath(*parts)
    if app_candidate.exists():
        return app_candidate

    return repo_candidate
