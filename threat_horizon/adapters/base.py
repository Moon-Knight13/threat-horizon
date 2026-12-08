"""Standard adapter contract, quota governor, and error isolation (Story 1.2, FR-10)."""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, TypeAlias, runtime_checkable

from pydantic import BaseModel, Field

from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, UnifiedEvent

logger = logging.getLogger(__name__)

RawEvent: TypeAlias = dict[str, Any]


class AdapterError(Exception):
    """Raised when an upstream intelligence source fetch fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retryable = retryable


class AdapterBudget(BaseModel):
    """Per-adapter API call quota and rate-limit governor."""

    daily_limit: int | None = Field(default=None, ge=0)
    used_today: int = Field(default=0, ge=0)
    rate_limit: float = Field(default=1.0, ge=0.0)
    cost_per_call: float = Field(default=0.0, ge=0.0)

    def can_call(self) -> bool:
        """Return True when the adapter has remaining daily quota."""
        return self.daily_limit is None or self.used_today < self.daily_limit

    def record_call(self) -> None:
        """Increment daily API call counter."""
        self.used_today += 1

    def reset_daily(self) -> None:
        """Reset daily API call counter back to zero."""
        self.used_today = 0


@runtime_checkable
class EventPublisher(Protocol):
    """Structural protocol for publishing normalised events without bus coupling."""

    async def publish(self, event: UnifiedEvent) -> Any:
        """Publish a validated UnifiedEvent to downstream consumers."""


class BaseAdapter(ABC):
    """Abstract base class for all intelligence source adapters."""

    name: str
    domain: Domain
    grade: SourceGrade
    poll_interval: timedelta
    budget: AdapterBudget
    _known_lag: timedelta = timedelta(0)
    last_success: datetime | None = None
    consecutive_failures: int = 0

    def __init__(
        self,
        name: str | None = None,
        domain: Domain | None = None,
        grade: SourceGrade | None = None,
        poll_interval: timedelta | None = None,
        budget: AdapterBudget | None = None,
        *,
        known_lag: timedelta | None = None,
    ) -> None:
        cls = type(self)
        resolved_name = name if name is not None else getattr(cls, "name", None)
        resolved_domain = domain if domain is not None else getattr(cls, "domain", None)
        resolved_grade = grade if grade is not None else getattr(cls, "grade", None)
        resolved_interval = (
            poll_interval if poll_interval is not None else getattr(cls, "poll_interval", None)
        )

        if (
            resolved_name is None
            or resolved_domain is None
            or resolved_grade is None
            or resolved_interval is None
        ):
            missing = [
                attr_name
                for attr_name, val in (
                    ("name", resolved_name),
                    ("domain", resolved_domain),
                    ("grade", resolved_grade),
                    ("poll_interval", resolved_interval),
                )
                if val is None
            ]
            msg = f"Missing required adapter attributes: {', '.join(missing)}"
            raise TypeError(msg)

        self.name = resolved_name
        self.domain = Domain(resolved_domain)
        self.grade = SourceGrade(resolved_grade)
        self.poll_interval = resolved_interval

        if budget is not None:
            self.budget = budget
        else:
            class_budget = getattr(cls, "budget", None)
            self.budget = (
                class_budget.model_copy(deep=True)
                if isinstance(class_budget, AdapterBudget)
                else AdapterBudget()
            )

        if known_lag is not None:
            self._known_lag = known_lag
        else:
            class_lag = getattr(cls, "_known_lag", None)
            self._known_lag = class_lag if isinstance(class_lag, timedelta) else timedelta(0)

        self.last_success = None
        self.consecutive_failures = 0
        self.next_retry_delay = 0.0
        self._run_lock = asyncio.Lock()

    @abstractmethod
    async def fetch(self) -> list[RawEvent]:
        """Fetch raw records from the upstream source."""

    @abstractmethod
    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Transform a single raw source record into a validated UnifiedEvent."""

    def _backoff(self) -> float:
        """Increment failure count and return capped exponential backoff in seconds."""
        self.consecutive_failures += 1
        delay = float(min(30.0 * (2 ** (self.consecutive_failures - 1)), 120.0))
        self.next_retry_delay = delay
        logger.debug(
            "%s: consecutive_failures=%d backoff=%.1fs",
            self.name,
            self.consecutive_failures,
            delay,
        )
        return delay

    async def run(self, bus: EventPublisher) -> list[UnifiedEvent]:
        """Execute one isolated fetch-normalise-publish polling cycle."""
        async with self._run_lock:
            return await self._run_locked(bus)

    async def _run_locked(self, bus: EventPublisher) -> list[UnifiedEvent]:
        if not self.budget.can_call():
            logger.warning("%s: budget exhausted, skipping", self.name)
            return []

        self.budget.record_call()
        try:
            raw_events = await self.fetch()
        except AdapterError as exc:
            logger.error("%s: fetch failed: %s", self.name, exc)
            self._backoff()
            return []
        except Exception as exc:
            logger.error("%s: unexpected fetch error: %s", self.name, exc)
            self._backoff()
            return []

        if not raw_events:
            logger.info("%s: fetched 0 events", self.name)
            self.last_success = datetime.now(UTC)
            self.consecutive_failures = 0
            return []

        published: list[UnifiedEvent] = []
        seen_keys: set[tuple[str, str, str]] = set()

        for raw in raw_events:
            try:
                event = self.normalise(raw)
            except Exception as exc:
                logger.warning("%s: dropping malformed event: %s", self.name, exc)
                continue

            now = datetime.now(UTC)
            event.freshness = EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            )

            if event.metadata.external_id is not None:
                dedup_key = (event.source, event.event_type, event.metadata.external_id)
                if dedup_key in seen_keys:
                    logger.info("%s: skipping duplicate event %s", self.name, dedup_key)
                    continue
                seen_keys.add(dedup_key)

            await bus.publish(event)
            published.append(event)

        if published:
            self.last_success = datetime.now(UTC)
            self.consecutive_failures = 0
        else:
            logger.warning(
                "%s: all %d events dropped during normalisation",
                self.name, len(raw_events),
            )

        return published
