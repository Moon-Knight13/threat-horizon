"""FastAPI application factory assembling health and core intelligence routes (FR-40)."""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from threat_horizon import __version__
from threat_horizon.api.health import router as health_router
from threat_horizon.api.routes import ApiState, refresh_pipeline_state
from threat_horizon.api.routes import router as api_router

logger = logging.getLogger(__name__)


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Optionally hydrate ApiState from live OSINT adapters on startup."""
    if os.getenv("THREAT_HORIZON_HYDRATE_ON_STARTUP") == "1":
        try:
            await refresh_pipeline_state(application.state.api_state)
        except Exception as exc:
            logger.warning("Startup OSINT hydration failed: %s", exc)
    yield


def create_app(state: ApiState | None = None) -> FastAPI:
    """Create and configure the Threat Horizon FastAPI application."""
    application = FastAPI(
        title="Threat Horizon API",
        version=__version__,
        lifespan=_lifespan,
    )
    application.state.api_state = state if state is not None else ApiState()
    application.include_router(health_router)
    application.include_router(api_router)
    return application


app = create_app()

__all__ = ["ApiState", "app", "create_app"]
