"""FastAPI deploy skeleton and Cloud Run health check endpoint (FR-50)."""

from __future__ import annotations

from fastapi import APIRouter, FastAPI

from threat_horizon import __version__

router = APIRouter()


@router.get("/health")
def health_check() -> dict[str, str]:
    """Return service liveness status and package version."""
    return {"status": "ok", "version": __version__}


def create_app() -> FastAPI:
    """Create and configure the Threat Horizon FastAPI application."""
    application = FastAPI(title="Threat Horizon API", version=__version__)
    application.include_router(router)
    return application


app = create_app()

__all__ = ["app", "create_app", "health_check", "router"]
