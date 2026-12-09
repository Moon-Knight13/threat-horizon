"""Closed-loop Commander Action & 'Did It Move?' tracker (US-V2-04)."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from threat_horizon.engine.countermeasure_log import (
    CountermeasureLogEntry,
    InMemoryCountermeasureLogStore,
)
from threat_horizon.engine.countermeasures import CountermeasureCard
from threat_horizon.engine.effectiveness import EffectivenessReport, measure_effectiveness
from threat_horizon.engine.narratives import (
    NarrativeSnapshot,
    NarrativeTracker,
    PinnedNarrative,
)
from threat_horizon.models.cluster import ThreatCluster

SESSION_CM_STORE_KEY = "th_v2_cm_store"
SESSION_TRACKER_KEY = "th_v2_narrative_tracker"
SESSION_SIMULATED_SLOT = "th_v2_simulated_outcomes"
SESSION_REPLAY_STEP_KEY = "th_v2_replay_step"

EXERCISE_TIMELINE_STEPS: tuple[str, ...] = (
    "T-48h Early I&W",
    "T-0 Decision Point",
    "T+24h Post-Action Outcome",
)

AWAITING_CYCLE_MESSAGE = (
    "Action Ordered — Tracking Baseline Captured (awaiting next OSINT cycle)"
)


def _resolve_st(st_module: Any) -> Any:
    """Return injected Streamlit-compatible module or lazily import streamlit."""
    if st_module is not None:
        return st_module
    import streamlit as st

    return st


def _ensure_session_state(st: Any) -> MutableMapping[str, Any]:
    """Return st.session_state, initializing a dict fallback for minimal test stubs."""
    state = getattr(st, "session_state", None)
    if state is None:
        state = {}
        st.session_state = state
    if isinstance(state, MutableMapping):
        return state
    return {}


def _get_stores(
    session_state: MutableMapping[str, Any],
) -> tuple[InMemoryCountermeasureLogStore, NarrativeTracker, set[str]]:
    """Retrieve or initialize session-backed countermeasure store, tracker, and sim set."""
    cm_store = session_state.get(SESSION_CM_STORE_KEY)
    if not isinstance(cm_store, InMemoryCountermeasureLogStore):
        cm_store = InMemoryCountermeasureLogStore()
        session_state[SESSION_CM_STORE_KEY] = cm_store

    tracker = session_state.get(SESSION_TRACKER_KEY)
    if not isinstance(tracker, NarrativeTracker):
        tracker = NarrativeTracker()
        session_state[SESSION_TRACKER_KEY] = tracker

    simulated = session_state.get(SESSION_SIMULATED_SLOT)
    if not isinstance(simulated, set):
        simulated = set()
        session_state[SESSION_SIMULATED_SLOT] = simulated

    return cm_store, tracker, simulated


def _extract_cluster_summary(cluster: ThreatCluster | Mapping[str, Any]) -> dict[str, Any]:
    """Extract normalized cluster metrics from either ThreatCluster or dict mapping."""
    if isinstance(cluster, Mapping):
        cid = str(cluster.get("id", "cluster-unknown"))
        entities = cluster.get("entities") or []
        entity_names = [
            str(e.get("value", "") if isinstance(e, Mapping) else getattr(e, "value", ""))
            for e in entities[:3]
        ]
        label = ", ".join(n for n in entity_names if n) or f"Cluster {cid}"
        tri = cluster.get("triangulation") or {}
        contradiction = float(
            tri.get("contradiction_bonus", 0.0)
            if isinstance(tri, Mapping)
            else getattr(tri, "contradiction_bonus", 0.0)
        )
        events = cluster.get("events") or []
        domains = cluster.get("domains") or []
        warnings = cluster.get("warnings") or []
        iw_firing = sum(
            1
            for w in warnings
            if (w.get("status") if isinstance(w, Mapping) else getattr(w, "status", "")) == "firing"
        )
        raw_tone = cluster.get("mean_tone")
        mean_tone = float(raw_tone) if raw_tone is not None else -3.5
        return {
            "id": cid,
            "label": label,
            "contradiction": max(0.0, contradiction),
            "volume": max(1, len(events)),
            "domain_spread": max(1, len(domains)),
            "iw_firing": iw_firing,
            "mean_tone": mean_tone,
        }

    entity_names = [e.value for e in cluster.entities[:3]]
    label = ", ".join(entity_names) or f"Cluster {cluster.id}"
    iw_firing = sum(1 for w in cluster.warnings if w.status == "firing")
    return {
        "id": cluster.id,
        "label": label,
        "contradiction": max(0.0, float(cluster.triangulation.contradiction_bonus)),
        "volume": max(1, len(cluster.events)),
        "domain_spread": max(1, len(cluster.domains)),
        "iw_firing": iw_firing,
        "mean_tone": -3.5,
    }


def _to_countermeasure_card(
    card: CountermeasureCard | Mapping[str, Any],
    index: int,
) -> tuple[CountermeasureCard, str | None]:
    """Normalize a CountermeasureCard or mapping into (CountermeasureCard, optional cluster_id)."""
    if isinstance(card, CountermeasureCard):
        return card, None

    raw_fw = str(card.get("framework", "D3FEND"))
    framework: Literal["D3FEND", "DISARM Blue"] = (
        "DISARM Blue" if raw_fw == "DISARM Blue" else "D3FEND"
    )
    raw_priority = str(card.get("priority", "medium")).lower()
    priority: Literal["low", "medium", "high", "critical"] = (
        raw_priority  # type: ignore[assignment]
        if raw_priority in {"low", "medium", "high", "critical"}
        else "medium"
    )
    cluster_id = card.get("cluster_id")
    normalized = CountermeasureCard(
        id=str(card.get("id", f"CM-{index + 1}")),
        framework=framework,
        title=str(card.get("title", f"Operational Action {index + 1}")),
        description=str(card.get("description", "Execute defensive countermeasure.")),
        source_technique_id=str(card.get("source_technique_id", "T1190")),
        source_framework=str(card.get("source_framework", "ATT&CK")),
        tactic=str(card.get("tactic", "Harden")),
        priority=priority,
        action_steps=[str(s) for s in (card.get("action_steps") or ())],
    )
    return normalized, str(cluster_id) if cluster_id else None


def _ensure_baseline_snapshot(
    tracker: NarrativeTracker,
    cluster: ThreatCluster | Mapping[str, Any],
    *,
    cycle_at: datetime,
) -> PinnedNarrative:
    """Pin cluster if needed and ensure at least one pre-action baseline snapshot exists."""
    summary = _extract_cluster_summary(cluster)
    if isinstance(cluster, ThreatCluster):
        pinned = tracker.pin(cluster, label=summary["label"], pinned_at=cycle_at)
    else:
        pinned = tracker.pin(summary["id"], label=summary["label"], pinned_at=cycle_at)

    if not pinned.snapshots:
        pinned.snapshots.append(
            NarrativeSnapshot(
                narrative_id=pinned.id,
                cluster_id=pinned.cluster_id,
                cycle_at=cycle_at,
                mean_tone=summary["mean_tone"],
                contradiction_score=summary["contradiction"],
                article_volume=summary["volume"],
                domain_spread=summary["domain_spread"],
                iw_firing_count=summary["iw_firing"],
            )
        )
    return pinned


def _record_simulated_outcome(
    pinned: PinnedNarrative,
    applied_at: datetime,
) -> NarrativeSnapshot:
    """Append a clearly badged simulated +1 cycle post-action snapshot."""
    baseline = pinned.snapshots[-1] if pinned.snapshots else None
    base_tone = baseline.mean_tone if baseline and baseline.mean_tone is not None else -3.5
    base_contra = baseline.contradiction_score if baseline else 0.5
    base_vol = baseline.article_volume if baseline else 10
    base_spread = baseline.domain_spread if baseline else 2
    base_iw = baseline.iw_firing_count if baseline else 2

    sim_snapshot = NarrativeSnapshot(
        narrative_id=pinned.id,
        cluster_id=pinned.cluster_id,
        cycle_at=applied_at + timedelta(hours=24),
        mean_tone=round(base_tone + 1.8, 2),
        contradiction_score=round(max(0.0, base_contra - 0.25), 2),
        article_volume=max(1, int(base_vol * 0.6)),
        domain_spread=max(1, base_spread - 1),
        iw_firing_count=max(0, base_iw - 1),
    )
    pinned.snapshots.append(sim_snapshot)
    return sim_snapshot


def _seed_replay_exercise(
    store: InMemoryCountermeasureLogStore,
    tracker: NarrativeTracker,
    clusters: Sequence[ThreatCluster | Mapping[str, Any]],
    countermeasures: Sequence[CountermeasureCard | Mapping[str, Any]],
) -> None:
    """Seed Golden Thread T-48h / T-0 / T+24h exercise state when replay starts fresh."""
    if not clusters or tracker.list_pinned():
        return

    lead_cluster = clusters[0]
    summary = _extract_cluster_summary(lead_cluster)
    t0 = datetime.now(UTC)
    pinned = _ensure_baseline_snapshot(
        tracker,
        lead_cluster,
        cycle_at=t0 - timedelta(hours=48),
    )
    pinned.snapshots.append(
        NarrativeSnapshot(
            narrative_id=pinned.id,
            cluster_id=pinned.cluster_id,
            cycle_at=t0 + timedelta(hours=24),
            mean_tone=round(summary["mean_tone"] + 2.2, 2),
            contradiction_score=round(max(0.0, summary["contradiction"] - 0.3), 2),
            article_volume=max(1, int(summary["volume"] * 0.5)),
            domain_spread=max(1, summary["domain_spread"] - 1),
            iw_firing_count=max(0, summary["iw_firing"] - 1),
        )
    )

    if countermeasures and not store.list_entries(status="applied"):
        card, target_cid = _to_countermeasure_card(countermeasures[0], 0)
        entry = store.log_suggested(
            target_cid or summary["id"],
            card,
            suggested_at=t0 - timedelta(hours=12),
        )
        store.mark_applied(entry.id, applied_at=t0)


def _render_timeline_scrubber(st: Any, feed_mode: str) -> str | None:
    """Render the 3-step Exercise Timeline scrubber in replay mode."""
    if feed_mode != "replay":
        return None

    session_state = _ensure_session_state(st)
    options = list(EXERCISE_TIMELINE_STEPS)
    stored_step = session_state.get(SESSION_REPLAY_STEP_KEY)
    default_step = str(stored_step) if stored_step in options else EXERCISE_TIMELINE_STEPS[-1]
    scrubber_key = "th_v2_exercise_timeline"

    if hasattr(st, "select_slider"):
        if scrubber_key in session_state:
            session_state[scrubber_key] = default_step
            selected = str(
                st.select_slider(
                    "Exercise Timeline",
                    options=options,
                    key=scrubber_key,
                )
            )
        else:
            selected = str(
                st.select_slider(
                    "Exercise Timeline",
                    options=options,
                    value=default_step,
                    key=scrubber_key,
                )
            )
        session_state[SESSION_REPLAY_STEP_KEY] = selected
        return selected
    if hasattr(st, "radio"):
        selected = str(
            st.radio(
                "Exercise Timeline",
                options=options,
                index=options.index(default_step),
                key=scrubber_key,
            )
        )
        session_state[SESSION_REPLAY_STEP_KEY] = selected
        return selected
    return default_step


def _format_delta(value: float | None, precision: int = 2) -> str:
    """Format a numeric delta safely for st.metric."""
    if value is None:
        return "N/A"
    return f"{value:+.{precision}f}"


def _render_effectiveness_card(
    st: Any,
    pinned: PinnedNarrative,
    applied_entry: CountermeasureLogEntry | None,
    simulated_ids: set[str],
    feed_mode: str,
) -> EffectivenessReport:
    """Compute and render 'Did It Move?' effectiveness metrics for a pinned narrative."""
    ref_time = (
        applied_entry.applied_at
        if applied_entry is not None and applied_entry.applied_at is not None
        else pinned.pinned_at
    )
    report = measure_effectiveness(
        pinned,
        ref_time,
        countermeasure_id=applied_entry.countermeasure_id if applied_entry else None,
    )

    st.markdown(f"**Tracked Narrative:** {pinned.label} (`{pinned.cluster_id}`)")

    if report.status == "insufficient_data" and report.post_window.snapshot_count == 0:
        st.info(AWAITING_CYCLE_MESSAGE)
        if st.button(
            "Simulate +1 Cycle Outcome",
            key=f"sim_outcome_{pinned.cluster_id}",
        ):
            _record_simulated_outcome(pinned, ref_time)
            simulated_ids.add(pinned.cluster_id)
            report = measure_effectiveness(
                pinned,
                ref_time,
                countermeasure_id=applied_entry.countermeasure_id if applied_entry else None,
            )
        else:
            return report

    if pinned.cluster_id in simulated_ids:
        st.caption("Provenance: SIMULATED +1 CYCLE OUTCOME (DEMO)")
    else:
        badge = "HISTORICAL REPLAY — SIMULATED EXERCISE HISTORY" if feed_mode == "replay" else (
            "SIMULATED EXERCISE HISTORY"
        )
        st.caption(f"Provenance: {badge}")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Tone Delta", _format_delta(report.tone_delta, 2))
    with col2:
        st.metric("Volume Delta", _format_delta(report.volume_delta, 1))
    with col3:
        st.metric("Contradiction Delta", _format_delta(report.contradiction_delta, 2))
    with col4:
        st.metric("I&W Firing Delta", _format_delta(report.iw_firing_delta, 2))

    st.markdown(f"**Effectiveness ({report.status.upper()}):** {report.summary}")
    return report


def render_action_loop(
    clusters: Sequence[ThreatCluster | Mapping[str, Any]] | None,
    countermeasures: Sequence[CountermeasureCard | Mapping[str, Any]] | None,
    *,
    feed_mode: str = "live",
    st_module: Any = None,
) -> dict[str, Any]:
    """Render persistent Commander actions, replay scrubber, and 'Did It Move?' tracker."""
    st = _resolve_st(st_module)
    session_state = _ensure_session_state(st)
    cm_store, tracker, simulated_ids = _get_stores(session_state)

    cluster_list = list(clusters or ())
    cm_list = list(countermeasures or ())
    cluster_by_id = {_extract_cluster_summary(c)["id"]: c for c in cluster_list}
    default_cluster = cluster_list[0] if cluster_list else None
    default_cluster_id = (
        _extract_cluster_summary(default_cluster)["id"] if default_cluster is not None else "global"
    )

    if feed_mode == "replay":
        _seed_replay_exercise(cm_store, tracker, cluster_list, cm_list)

    st.subheader("Commander Actions & 'Did It Move?' Tracker")
    timeline_step = _render_timeline_scrubber(st, feed_mode)

    if timeline_step == "T-48h Early I&W":
        st.info(
            "T-48h Early I&W: Cross-domain indicators firing prior to Commander intervention."
        )
        for cluster in cluster_list[:3]:
            summary = _extract_cluster_summary(cluster)
            st.markdown(
                f"- **{summary['label']}** — I&W Firing: `{summary['iw_firing']}`, "
                f"Contradiction: `{summary['contradiction']:.2f}`, Volume: `{summary['volume']}`"
            )
    elif timeline_step == "T-0 Decision Point":
        st.info("T-0 Decision Point: Commander reviews D3FEND / DISARM Blue options and orders.")

    if not cm_list:
        st.info("No recommended operational actions available for current clusters.")
    else:
        for idx, raw_card in enumerate(cm_list):
            card, card_cluster_id = _to_countermeasure_card(raw_card, idx)
            target_cid = card_cluster_id or default_cluster_id
            entry = cm_store.log_suggested(target_cid, card)

            header = f"[{card.framework}] {card.id}: {card.title} ({card.priority.upper()})"
            with st.expander(header):
                st.caption(f"Tactic: {card.tactic} | Target Cluster: {target_cid}")
                st.markdown(card.description)
                for step in card.action_steps:
                    st.markdown(f"- **Order:** {step}")

                if entry.status == "applied":
                    applied_str = (
                        entry.applied_at.strftime("%Y-%m-%d %H:%M UTC")
                        if entry.applied_at is not None
                        else "recorded"
                    )
                    st.success(f"Ordered / Applied ({applied_str})")
                elif st.button("Order / Mark Applied", key=f"order_action_{entry.id}_{idx}"):
                    applied_at = datetime.now(UTC)
                    cm_store.mark_applied(entry.id, applied_at=applied_at)
                    target_cluster = cluster_by_id.get(target_cid, default_cluster)
                    if target_cluster is not None:
                        _ensure_baseline_snapshot(
                            tracker,
                            target_cluster,
                            cycle_at=applied_at - timedelta(seconds=1),
                        )
                    else:
                        tracker.pin(target_cid, pinned_at=applied_at - timedelta(seconds=1))
                    st.success("Ordered / Applied (baseline captured)")

    reports: list[EffectivenessReport] = []
    if timeline_step != "T-48h Early I&W":
        pinned_list = tracker.list_pinned()
        applied_entries = cm_store.list_entries(status="applied")
        applied_by_cluster: dict[str, CountermeasureLogEntry] = {
            e.cluster_id: e for e in applied_entries
        }
        for pinned in pinned_list:
            linked_entry = applied_by_cluster.get(pinned.cluster_id) or (
                applied_entries[0] if applied_entries else None
            )
            reports.append(
                _render_effectiveness_card(
                    st,
                    pinned,
                    linked_entry,
                    simulated_ids,
                    feed_mode,
                )
            )

    return {
        "feed_mode": feed_mode,
        "timeline_step": timeline_step,
        "ordered_action_ids": [e.id for e in cm_store.list_entries(status="applied")],
        "pinned_cluster_ids": [p.cluster_id for p in tracker.list_pinned()],
        "effectiveness_reports": reports,
    }
