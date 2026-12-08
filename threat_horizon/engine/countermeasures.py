"""D3FEND and DISARM Blue countermeasure mapping and card helpers (Story 9.2, FR-35)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field

from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.enums import WarningLevel
from threat_horizon.models.event import FrameworkMapping, UnifiedEvent

CountermeasurePriority = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class _CountermeasureSpec:
    """Static definition of a D3FEND or DISARM Blue countermeasure."""

    id: str
    framework: Literal["D3FEND", "DISARM Blue"]
    title: str
    description: str
    tactic: str
    action_steps: tuple[str, ...]


class CountermeasureCard(BaseModel):
    """Actionable defensive countermeasure card mapped from a cluster technique."""

    id: str = Field(..., min_length=1)
    framework: Literal["D3FEND", "DISARM Blue"]
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    source_technique_id: str = Field(..., min_length=1)
    source_framework: str = Field(..., min_length=1)
    tactic: str = Field(..., min_length=1)
    priority: CountermeasurePriority = "medium"
    action_steps: list[str] = Field(default_factory=list)


_WARNING_PRIORITY_MAP: dict[WarningLevel, CountermeasurePriority] = {
    WarningLevel.ROUTINE: "low",
    WarningLevel.ELEVATED: "medium",
    WarningLevel.HIGH: "high",
    WarningLevel.CRITICAL: "critical",
}

_ATTACK_TO_D3FEND: dict[str, tuple[_CountermeasureSpec, ...]] = {
    "T1190": (
        _CountermeasureSpec(
            id="D3-SPA",
            framework="D3FEND",
            title="Software Patching & Application Hardening",
            description="Patch public-facing services and restrict exposed management interfaces.",
            tactic="Harden",
            action_steps=(
                "Apply vendor security patches to internet-facing applications.",
                "Restrict administrative endpoints behind VPN or zero-trust access.",
            ),
        ),
        _CountermeasureSpec(
            id="D3-NTF",
            framework="D3FEND",
            title="Network Traffic Filtering",
            description="Enforce WAF and ingress firewall rules against known exploit signatures.",
            tactic="Isolate",
            action_steps=(
                "Enable WAF virtual patching rules for the targeted CVE.",
                "Block anomalous inbound payloads at edge firewall.",
            ),
        ),
    ),
    "T1486": (
        _CountermeasureSpec(
            id="D3-BDR",
            framework="D3FEND",
            title="Backup & Immutable Recovery",
            description="Verify offline/immutable backups to defeat ransomware encryption impact.",
            tactic="Restore",
            action_steps=(
                "Confirm offline and immutable backup snapshots are recent and tested.",
                "Isolate affected hosts from shared storage volumes immediately.",
            ),
        ),
        _CountermeasureSpec(
            id="D3-EFA",
            framework="D3FEND",
            title="File Access & Encryption Anomaly Detection",
            description="Alert on rapid mass file modification or entropy spikes.",
            tactic="Detect",
            action_steps=(
                "Enable EDR ransomware behavioural blocking on endpoints.",
                "Monitor SMB/NFS shares for high-rate file rename patterns.",
            ),
        ),
    ),
    "T1059": (
        _CountermeasureSpec(
            id="D3-PSA",
            framework="D3FEND",
            title="Process Spawn & Script Execution Control",
            description="Constrain script interpreters and enforce signed script policies.",
            tactic="Harden",
            action_steps=(
                "Enable PowerShell Constrained Language Mode and script block logging.",
                "Restrict shell interpreter execution from office/browser parent processes.",
            ),
        ),
    ),
    "T1068": (
        _CountermeasureSpec(
            id="D3-IOPR",
            framework="D3FEND",
            title="Kernel & Privilege Escalation Hardening",
            description="Patch local privilege escalation flaws and enforce least privilege.",
            tactic="Harden",
            action_steps=(
                "Prioritise OS kernel and local service security updates.",
                "Audit sudoers and service account privileges for least privilege.",
            ),
        ),
    ),
    "T1611": (
        _CountermeasureSpec(
            id="D3-CH",
            framework="D3FEND",
            title="Container Isolation & Host Hardening",
            description="Prevent container-to-host escapes via rootless runtime and seccomp.",
            tactic="Isolate",
            action_steps=(
                "Disable privileged containers and hostPath mounts.",
                "Enforce seccomp, AppArmor, and read-only root filesystems.",
            ),
        ),
    ),
    "T1566": (
        _CountermeasureSpec(
            id="D3-MFA",
            framework="D3FEND",
            title="Phishing-Resistant Authentication & Mail Filtering",
            description="Enforce FIDO2/WebAuthn MFA and quarantine suspicious attachments.",
            tactic="Harden",
            action_steps=(
                "Require FIDO2/hardware-backed MFA for all remote and privileged logins.",
                "Enforce DMARC reject policy and attachment sandboxing.",
            ),
        ),
    ),
    "T1078": (
        _CountermeasureSpec(
            id="D3-UAM",
            framework="D3FEND",
            title="Credential & Session Anomaly Monitoring",
            description="Detect impossible travel, anomalous token reuse, and stale accounts.",
            tactic="Detect",
            action_steps=(
                "Revoke active refresh tokens on anomalous sign-in alerts.",
                "Audit and disable dormant or shared service accounts.",
            ),
        ),
    ),
}

_DISARM_TO_BLUE: dict[str, tuple[_CountermeasureSpec, ...]] = {
    "T0081": (
        _CountermeasureSpec(
            id="DB-001",
            framework="DISARM Blue",
            title="Pre-bunking & Authoritative Counter-Amplification",
            description=(
                "Publish verified status updates to counter coordinated narrative amplification."
            ),
            tactic="Counter-Narrative",
            action_steps=(
                "Issue concise factual status advisories through official channels.",
                "Share verified telemetry or incident timeline to reduce uncertainty.",
            ),
        ),
    ),
    "T0023": (
        _CountermeasureSpec(
            id="DB-002",
            framework="DISARM Blue",
            title="Fact-Check & Evidence-Based Debunking",
            description="Directly rebut distorted claims with primary-source technical evidence.",
            tactic="Expose",
            action_steps=(
                "Document specific factual discrepancies with verifiable timestamps.",
                "Coordinate consistent messaging with sector ISACs and national CERTs.",
            ),
        ),
    ),
    "T0049": (
        _CountermeasureSpec(
            id="DB-003",
            framework="DISARM Blue",
            title="Bot & Coordinated Inauthentic Behaviour Mitigation",
            description="Flag and report coordinated automated amplification networks.",
            tactic="Disrupt",
            action_steps=(
                "Cluster repetitive narrative postings for platform trust-and-safety reporting.",
                "Avoid amplifying unverified claims in public communications.",
            ),
        ),
    ),
    "T0072": (
        _CountermeasureSpec(
            id="DB-004",
            framework="DISARM Blue",
            title="Source Provenance & Attribution Verification",
            description="Verify domain provenance and impersonation indicators before citing.",
            tactic="Verify",
            action_steps=(
                "Check domain registration and lookalike typosquatting indicators.",
                "Warn stakeholders of impersonated institutional communications.",
            ),
        ),
    ),
}


def _lookup_specs(mapping: FrameworkMapping) -> tuple[_CountermeasureSpec, ...]:
    """Look up defensive countermeasure specs for an ATT&CK or DISARM mapping."""
    fw_upper = mapping.framework.strip().upper()
    tech_id = mapping.technique_id.strip().upper()
    base_id = tech_id.split(".", 1)[0]

    if "DISARM" in fw_upper:
        return _DISARM_TO_BLUE.get(tech_id) or _DISARM_TO_BLUE.get(base_id) or ()
    return _ATTACK_TO_D3FEND.get(tech_id) or _ATTACK_TO_D3FEND.get(base_id) or ()


def map_techniques_to_countermeasures(
    frameworks: Sequence[FrameworkMapping],
    *,
    warning_level: WarningLevel = WarningLevel.ROUTINE,
) -> list[CountermeasureCard]:
    """Map ATT&CK and DISARM techniques to deduplicated D3FEND / DISARM Blue cards."""
    priority = _WARNING_PRIORITY_MAP.get(warning_level, "medium")
    seen: set[tuple[str, str]] = set()
    cards: list[CountermeasureCard] = []

    for fw in frameworks:
        for spec in _lookup_specs(fw):
            key = (spec.framework, spec.id)
            if key in seen:
                continue
            seen.add(key)
            cards.append(
                CountermeasureCard(
                    id=spec.id,
                    framework=spec.framework,
                    title=spec.title,
                    description=spec.description,
                    source_technique_id=fw.technique_id,
                    source_framework=fw.framework,
                    tactic=spec.tactic,
                    priority=priority,
                    action_steps=list(spec.action_steps),
                )
            )
    return cards


def recommend_countermeasures_for_cluster(
    cluster: ThreatCluster,
    events: Sequence[UnifiedEvent],
) -> list[CountermeasureCard]:
    """Recommend D3FEND and DISARM Blue countermeasures for a ThreatCluster."""
    cluster_event_ids = set(cluster.events)
    frameworks: list[FrameworkMapping] = []
    for event in events:
        if cluster_event_ids and event.id not in cluster_event_ids:
            continue
        frameworks.extend(event.frameworks)

    return map_techniques_to_countermeasures(
        frameworks,
        warning_level=cluster.warning_level,
    )


def format_countermeasure_card(card: CountermeasureCard) -> dict[str, Any]:
    """Format a CountermeasureCard into display fields for dashboard st.expander."""
    return {
        "expander_label": f"[{card.framework}] {card.id}: {card.title} ({card.priority.upper()})",
        "id": card.id,
        "framework": card.framework,
        "title": card.title,
        "tactic": card.tactic,
        "priority": card.priority,
        "source_technique": f"{card.source_framework} {card.source_technique_id}",
        "description": card.description,
        "action_steps": list(card.action_steps),
    }


def render_countermeasure_cards(
    cards: Sequence[CountermeasureCard],
    st_module: Any | None = None,
) -> None:
    """Render each CountermeasureCard inside a Streamlit st.expander."""
    if st_module is None:
        import streamlit as st

        st_module = st

    for card in cards:
        data = format_countermeasure_card(card)
        with st_module.expander(data["expander_label"], expanded=False):
            st_module.caption(
                f"Tactic: {data['tactic']} | Mapped from: {data['source_technique']}"
            )
            st_module.markdown(data["description"])
            for step in data["action_steps"]:
                st_module.markdown(f"- {step}")
