"""Reusable UI building blocks for the SOC dashboard."""

from __future__ import annotations

import streamlit as st


def render_sidebar() -> None:
    """Consistent navigation sidebar on every page."""
    with st.sidebar:
        st.markdown(
            "<div class='sidebar-brand'>"
            "<div class='sidebar-brand-title'>SOC Threat Hunter</div>"
            "<div class='sidebar-brand-sub'>AI-powered multi-agent SOC</div>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.divider()
        st.markdown("<div class='sidebar-section-label'>Navigation</div>", unsafe_allow_html=True)
        st.page_link("dashboard.py", label="Home", icon=":material/home:")
        st.page_link("pages/1_hunt.py", label="Hunt", icon=":material/radar:")
        st.page_link("pages/2_cases.py", label="Cases", icon=":material/folder_open:")
        st.page_link("pages/3_metrics.py", label="Metrics", icon=":material/bar_chart:")
        st.divider()
        st.markdown(
            "<div class='sidebar-section-label'>Stack</div>"
            "<div class='sidebar-stack'>"
            "Wazuh &middot; OpenSearch<br>"
            "MISP &middot; OpenCTI &middot; Cortex<br>"
            "DFIR-IRIS &middot; LangGraph<br>"
            "CrewAI &middot; AutoGen &middot; FAISS<br>"
            "<span class='sidebar-accent'>phi3:latest</span> via Ollama"
            "</div>",
            unsafe_allow_html=True,
        )


def render_page_header(title: str, subtitle: str) -> None:
    st.markdown(
        f"<div class='page-header'><h1 style='margin:0'>{title}</h1></div>"
        f"<p class='page-subtitle'>{subtitle}</p>",
        unsafe_allow_html=True,
    )


def render_workflow_stepper(active_step: int) -> None:
    """Three-step hunt workflow indicator (0=idle, 1=prepare, 2=run, 3=results)."""
    steps = [
        (1, "Prepare", "Load and tag alerts"),
        (2, "Analyse", "Run AI agents"),
        (3, "Review", "Verdict and IOCs"),
    ]
    parts = []
    for num, title, desc in steps:
        if active_step > num:
            state = "done"
        elif active_step == num:
            state = "active"
        else:
            state = "pending"
        num_display = "&#10003;" if state == "done" else str(num)
        parts.append(
            f"<div class='wf-step wf-{state}'>"
            f"<div class='wf-num'>{num_display}</div>"
            f"<div class='wf-text'>"
            f"<div class='wf-title'>{title}</div>"
            f"<div class='wf-desc'>{desc}</div>"
            f"</div></div>"
        )
    st.markdown(f"<div class='workflow-bar'>{''.join(parts)}</div>", unsafe_allow_html=True)


def render_panel_title(title: str, badge: str = "", badge_colour: str = "#3b82f6") -> None:
    badge_html = (
        f"<span class='panel-badge' style='background:{badge_colour}22;"
        f"color:{badge_colour};border-color:{badge_colour}44'>{badge}</span>"
        if badge else ""
    )
    st.markdown(
        f"<div class='panel-head'><span class='panel-title'>{title}</span>{badge_html}</div>",
        unsafe_allow_html=True,
    )
