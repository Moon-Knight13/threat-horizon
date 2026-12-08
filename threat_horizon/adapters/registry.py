"""Adapter registry and fault-isolated batch runner across all 8 intelligence sources."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field

from threat_horizon.adapters.base import BaseAdapter, EventPublisher
from threat_horizon.adapters.career.arbeitnow import ArbeitnowAdapter
from threat_horizon.adapters.cisa_kev import CISAKEVAdapter
from threat_horizon.adapters.cyber.nvd import NVDAdapter
from threat_horizon.adapters.geopolitical.gdelt_events import GDELTEventsAdapter
from threat_horizon.adapters.government.cert_rss import ALL_GOV_FEEDS, GovCERTAdapter
from threat_horizon.adapters.hn_hiring import HNHiringAdapter
from threat_horizon.adapters.info_ops.gdelt_gkg import GDELTGKGAdapter
from threat_horizon.adapters.social.hackernews import HackerNewsAdapter
from threat_horizon.models.event import UnifiedEvent

logger = logging.getLogger(__name__)

ADAPTER_CLASSES: tuple[type[BaseAdapter], ...] = (
    NVDAdapter,
    CISAKEVAdapter,
    GDELTEventsAdapter,
    GDELTGKGAdapter,
    HackerNewsAdapter,
    HNHiringAdapter,
    ArbeitnowAdapter,
    GovCERTAdapter,
)


@dataclass(frozen=True)
class AdapterRunOutcome:
    """Execution outcome for a single adapter in a batch run."""

    adapter_name: str
    events: list[UnifiedEvent] = field(default_factory=list)
    error: str | None = None

    @property
    def ok(self) -> bool:
        """Return True when the adapter completed without raising."""
        return self.error is None


@dataclass(frozen=True)
class BatchRunResult:
    """Aggregated result of running all registered adapters."""

    events: list[UnifiedEvent] = field(default_factory=list)
    outcomes: list[AdapterRunOutcome] = field(default_factory=list)

    @property
    def failed_adapters(self) -> list[str]:
        """Return names of adapters whose run raised an unexpected error."""
        return [outcome.adapter_name for outcome in self.outcomes if not outcome.ok]

    @property
    def domain_counts(self) -> dict[str, int]:
        """Return event counts grouped by intelligence domain."""
        counts: dict[str, int] = {}
        for event in self.events:
            key = event.domain.value
            counts[key] = counts.get(key, 0) + 1
        return counts


def get_all_adapters(*, balanced: bool = True) -> list[BaseAdapter]:
    """Instantiate and return all 8 configured intelligence source adapters.

    When ``balanced=True`` (default), caps high-volume cyber feeds (NVD, CISA KEV)
    and expands government feeds so multi-domain signals are not drowned out by CVEs.
    """
    if not balanced:
        return [adapter_cls() for adapter_cls in ADAPTER_CLASSES]

    return [
        NVDAdapter(results_per_page=100),
        CISAKEVAdapter(max_records=100),
        GDELTEventsAdapter(max_events=150),
        GDELTGKGAdapter(max_records=150),
        HackerNewsAdapter(max_stories=50),
        HNHiringAdapter(),
        ArbeitnowAdapter(max_records=50),
        GovCERTAdapter(feeds=ALL_GOV_FEEDS),
    ]


async def _run_isolated(adapter: BaseAdapter, bus: EventPublisher) -> AdapterRunOutcome:
    try:
        events = await adapter.run(bus)
        return AdapterRunOutcome(adapter_name=adapter.name, events=events)
    except Exception as exc:
        logger.exception("%s: unhandled error during batch adapter run: %s", adapter.name, exc)
        return AdapterRunOutcome(adapter_name=adapter.name, error=str(exc))


async def run_all_adapters(
    bus: EventPublisher,
    *,
    adapters: Sequence[BaseAdapter] | None = None,
) -> BatchRunResult:
    """Run all adapters concurrently with per-adapter fault isolation."""
    selected = list(adapters) if adapters is not None else get_all_adapters()
    if not selected:
        return BatchRunResult()

    outcomes = list(await asyncio.gather(*(_run_isolated(adapter, bus) for adapter in selected)))
    all_events: list[UnifiedEvent] = []
    for outcome in outcomes:
        all_events.extend(outcome.events)
    return BatchRunResult(events=all_events, outcomes=outcomes)
