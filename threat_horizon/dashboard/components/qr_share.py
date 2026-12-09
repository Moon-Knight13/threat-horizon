"""Sidebar pop-out QR code share widget for live demos."""

from __future__ import annotations

import os
from typing import Any

import segno

DEFAULT_PUBLIC_URL = "https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app"
EXPLAINER_URL = "https://moon-knight13.github.io/threat-horizon/"
QR_TARGETS: tuple[str, ...] = ("Defence", "Business", "Personal", "Explainer")
_SPACE_TO_INDEX: dict[str, int] = {
    "defence": 0,
    "business": 1,
    "personal": 2,
}


def get_demo_app_url(space: str = "defence", base_url: str | None = None) -> str:
    """Return the live demo URL for the given space."""
    resolved_base = (
        base_url
        if base_url is not None
        else os.environ.get("THREAT_HORIZON_PUBLIC_URL", DEFAULT_PUBLIC_URL)
    )
    return f"{resolved_base.rstrip('/')}/?space={space}"


def generate_qr_svg(url: str, *, scale: int = 5) -> str:
    """Generate a self-contained inline SVG QR code for the given URL."""
    clean_url = url.strip()
    if not clean_url:
        raise ValueError("URL must not be empty")
    qr = segno.make(clean_url, error="m")
    svg: str = qr.svg_inline(scale=scale, dark="#0f172a", light="#ffffff")
    return svg


def _open_qr_container(sidebar: Any, label: str) -> Any | None:
    """Open a sidebar popover when supported, falling back to an expander."""
    if hasattr(sidebar, "popover"):
        return sidebar.popover(label)
    if hasattr(sidebar, "expander"):
        return sidebar.expander(label, expanded=False)
    return None


def _render_demo_link(container: Any, label: str, url: str) -> None:
    """Render a clickable demo link using link_button with markdown fallback."""
    if hasattr(container, "link_button"):
        container.link_button(label, url)
    elif hasattr(container, "markdown"):
        container.markdown(f"[{label}]({url})")


def render_qr_share_widget(
    *,
    space: str = "defence",
    st_module: Any = None,
) -> dict[str, str] | None:
    """Render a sidebar pop-out QR code share widget for live demos."""
    if st_module is None:
        import streamlit as st
    else:
        st = st_module

    sidebar = getattr(st, "sidebar", None)
    if sidebar is None:
        return None

    container_ctx = _open_qr_container(sidebar, "📱 Demo QR Code")
    if container_ctx is None:
        return None

    default_index = _SPACE_TO_INDEX.get(space.lower(), 0)

    with container_ctx as container:
        if hasattr(container, "caption"):
            container.caption("Scan to open on your phone while watching the demo.")

        selected_target = str(
            container.selectbox(
                "Target",
                list(QR_TARGETS),
                index=default_index,
                key="th_qr_share_target",
            )
        )
        url = (
            EXPLAINER_URL
            if selected_target == "Explainer"
            else get_demo_app_url(space=selected_target.lower())
        )
        svg = generate_qr_svg(url)

        if hasattr(container, "markdown"):
            container.markdown(
                f'<div style="display:flex;justify-content:center;padding:8px;'
                f'background:#ffffff;border-radius:8px;margin:6px 0;">{svg}</div>',
                unsafe_allow_html=True,
            )
        if hasattr(container, "code"):
            container.code(url)
        _render_demo_link(container, "Open Demo Link ->", url)

    return {
        "target": selected_target,
        "url": url,
        "svg": svg,
    }
