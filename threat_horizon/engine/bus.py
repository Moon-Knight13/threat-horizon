"""Cloud-agnostic EventBus abstraction and local in-memory broker (Story 1.3, FR-02)."""

from __future__ import annotations

import inspect
import logging
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import Any, TypeAlias

from pydantic import ValidationError

from threat_horizon.models.event import UnifiedEvent

logger = logging.getLogger(__name__)

EventHandler: TypeAlias = Callable[[UnifiedEvent], Awaitable[None] | None]


class EventBus(ABC):
    """Abstract event bus contract decoupling source adapters from downstream consumers."""

    @abstractmethod
    async def publish(self, event: UnifiedEvent | dict[str, Any]) -> bool:
        """Validate and publish a normalised event to all registered subscribers."""

    @abstractmethod
    def subscribe(self, handler: EventHandler) -> None:
        """Register a synchronous or asynchronous consumer callback."""


class InMemoryEventBus(EventBus):
    """In-memory event bus with Pydantic validation, dead-letter capture, and fault isolation."""

    def __init__(self) -> None:
        self._subscribers: list[EventHandler] = []
        self.dead_letter: list[tuple[Any, str]] = []

    def subscribe(self, handler: EventHandler) -> None:
        """Register an event handler to receive validated events in publication order."""
        self._subscribers.append(handler)

    async def publish(self, event: UnifiedEvent | dict[str, Any]) -> bool:
        """Validate payload as UnifiedEvent and fan out to subscribers in registration order."""
        try:
            payload: Any = event.model_dump() if isinstance(event, UnifiedEvent) else event
            validated_event = UnifiedEvent.model_validate(payload)
        except ValidationError as exc:
            reason = str(exc)
            logger.warning("Rejected invalid event payload on publish: %s", reason)
            self.dead_letter.append((event, reason))
            return False

        for handler in tuple(self._subscribers):
            try:
                result = handler(validated_event)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception(
                    "Subscriber %r raised an exception while handling event %s",
                    handler,
                    validated_event.id,
                )

        return True
