"""FastAPI application factory assembling health and core intelligence routes (FR-40)."""

from __future__ import annotations

from fastapi import FastAPI

from threat_horizon import __version__
from threat_horizon.api.health import router as health_router
from threat_horizon.api.routes import ApiState
from threat_horizon.api.routes import router as api_router


def create_app(state: ApiState | None = None) -> FastAPI:
    """Create and configure the Threat Horizon FastAPI application."""
    application = FastAPI(title="Threat Horizon API", version=__version__)
    application.state.api_state = state if state is not None else ApiState()
    application.include_router(health_router)
    application.include_router(api_router)
    return application


app = create_app()

__all__ = ["ApiState", "app", "create_app"]
