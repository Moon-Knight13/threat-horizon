"""Sidebar Feedback -> GitHub Issue widget for iterative design."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlencode

import httpx

DEFAULT_GITHUB_REPO = "Moon-Knight13/threat-horizon"
FEEDBACK_CATEGORIES: tuple[str, ...] = (
    "UI/UX",
    "Bug",
    "Feature Request",
    "Scenario / Data",
)
_CATEGORY_LABELS: dict[str, str] = {
    "UI/UX": "ui-ux",
    "Bug": "bug",
    "Feature Request": "enhancement",
    "Scenario / Data": "scenario-data",
}


def build_github_issue_url(
    title: str,
    body: str,
    *,
    labels: Sequence[str] | None = None,
    repo: str = DEFAULT_GITHUB_REPO,
) -> str:
    """Build a URL-encoded GitHub New Issue link with pre-filled title, body, and labels."""
    clean_repo = repo.strip().strip("/")
    params: dict[str, str] = {
        "title": title,
        "body": body,
    }
    if labels:
        clean_labels = [label.strip() for label in labels if label.strip()]
        if clean_labels:
            params["labels"] = ",".join(clean_labels)
    query = urlencode(params)
    return f"https://github.com/{clean_repo}/issues/new?{query}"


def format_feedback_body(
    category: str,
    notes: str,
    *,
    space: str | None = None,
    feed_mode: str | None = None,
    version: str | None = None,
    replay_step: str | None = None,
) -> str:
    """Format a structured markdown GitHub issue body with dashboard context metadata."""
    clean_notes = notes.strip() or "_No details provided._"
    lines = [
        f"**Category:** {category}",
        "",
        "### Details",
        clean_notes,
        "",
        "### Context",
        f"- **Space:** {space or 'N/A'}",
        f"- **Feed Mode:** {feed_mode or 'N/A'}",
        f"- **Version:** {version or 'N/A'}",
        f"- **Replay Step:** {replay_step or 'N/A'}",
    ]
    return "\n".join(lines)


def submit_github_issue(
    title: str,
    body: str,
    *,
    labels: Sequence[str] | None = None,
    token: str | None = None,
    repo: str = DEFAULT_GITHUB_REPO,
) -> str | None:
    """Create a GitHub issue via REST API when a token is configured; otherwise return None."""
    auth_token = (token if token is not None else os.environ.get("GITHUB_TOKEN", "")).strip()
    if not auth_token:
        return None

    clean_repo = repo.strip().strip("/")
    payload: dict[str, Any] = {"title": title, "body": body}
    if labels:
        clean_labels = [label.strip() for label in labels if label.strip()]
        if clean_labels:
            payload["labels"] = clean_labels

    headers = {
        "Authorization": f"Bearer {auth_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    response = httpx.post(
        f"https://api.github.com/repos/{clean_repo}/issues",
        headers=headers,
        json=payload,
        timeout=15.0,
    )
    response.raise_for_status()
    data = response.json()
    if isinstance(data, dict):
        html_url = data.get("html_url")
        return str(html_url) if html_url else None
    return None


def _render_issue_link(container: Any, label: str, url: str) -> None:
    """Render a clickable GitHub issue link using link_button with markdown fallback."""
    if hasattr(container, "link_button"):
        container.link_button(label, url)
    elif hasattr(container, "markdown"):
        container.markdown(f"[{label}]({url})")


def render_feedback_widget(
    *,
    space: str | None = None,
    feed_mode: str | None = None,
    version: str | None = None,
    replay_step: str | None = None,
    st_module: Any = None,
) -> dict[str, Any] | None:
    """Render the sidebar Feedback -> GitHub Issue expander widget."""
    if st_module is None:
        import streamlit as st
    else:
        st = st_module

    sidebar = getattr(st, "sidebar", None)
    if sidebar is None or not hasattr(sidebar, "expander"):
        return None

    has_token = bool(os.environ.get("GITHUB_TOKEN", "").strip())

    with sidebar.expander("Send Feedback / Report Issue", expanded=False) as container:
        category = container.selectbox(
            "Category",
            list(FEEDBACK_CATEGORIES),
            key="th_feedback_category",
        )
        title = container.text_input(
            "Summary",
            placeholder="Short summary of your feedback or issue",
            key="th_feedback_title",
        )
        notes = container.text_area(
            "Details",
            placeholder="Observations, steps, or suggested improvement...",
            key="th_feedback_notes",
        )

        clean_title = str(title).strip()
        clean_notes = str(notes).strip()
        labels = ["feedback", _CATEGORY_LABELS.get(str(category), "triage")]
        issue_title = f"[{category}] {clean_title}" if clean_title else f"[{category}] Feedback"
        issue_body = format_feedback_body(
            str(category),
            clean_notes,
            space=space,
            feed_mode=feed_mode,
            version=version,
            replay_step=replay_step,
        )
        issue_url = build_github_issue_url(issue_title, issue_body, labels=labels)

        created_url: str | None = None
        if has_token:
            if hasattr(container, "button") and container.button(
                "Submit Issue to GitHub",
                key="th_feedback_submit_btn",
            ):
                if not clean_title and not clean_notes:
                    if hasattr(container, "warning"):
                        container.warning("Please enter a summary or details before submitting.")
                else:
                    try:
                        created_url = submit_github_issue(
                            issue_title,
                            issue_body,
                            labels=labels,
                        )
                        if created_url and hasattr(container, "success"):
                            container.success(f"Created GitHub issue: {created_url}")
                        elif not created_url and hasattr(container, "error"):
                            container.error(
                                "Could not submit issue directly. Use the pre-filled link below."
                            )
                    except (httpx.HTTPError, ValueError):
                        if hasattr(container, "error"):
                            container.error(
                                "Could not submit issue directly. Use the pre-filled link below."
                            )
            _render_issue_link(container, "Open Pre-Filled GitHub Issue ->", issue_url)
        else:
            if clean_title or clean_notes:
                _render_issue_link(container, "Open Pre-Filled GitHub Issue ->", issue_url)
            elif hasattr(container, "caption"):
                container.caption(
                    "Enter a summary or details to generate a pre-filled GitHub issue link."
                )

    return {
        "category": str(category),
        "title": issue_title,
        "issue_url": issue_url,
        "created_url": created_url,
        "has_token": has_token,
    }
