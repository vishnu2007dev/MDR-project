"""
ui/dashboard.py — SOC Threat Hunter dashboard entry point.

Run with:
  cd soc-project && python -m streamlit run ui/dashboard.py
"""

import streamlit as st
import sys, os

_SOC_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SOC_ROOT not in sys.path:
    sys.path.insert(0, _SOC_ROOT)

from ui.theme import inject_theme
from ui.components import render_sidebar

st.set_page_config(
    page_title="SOC Threat Hunter",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_theme()

render_sidebar()

# ── Landing ───────────────────────────────────────────────────────────────────
st.markdown(
    "<div class='hero-banner'>"
    "<div class='hero-title'>AI-Powered Threat Hunting</div>"
    "<div class='hero-sub'>Four specialised agents analyse endpoint, network, and identity "
    "telemetry — then enrich IOCs and open DFIR-IRIS cases automatically.</div>"
    "</div>",
    unsafe_allow_html=True,
)

st.page_link("pages/1_hunt.py", label="Start a hunt", icon=":material/radar:")
st.markdown("<br>", unsafe_allow_html=True)

# Status row
c1, c2, c3, c4, c5 = st.columns(5)
for col, label, value, colour in [
    (c1, "LLM",       "phi3:latest",  "#3b82f6"),
    (c2, "Agents",    "4 active",     "#22c55e"),
    (c3, "TI Sources","MISP · OpenCTI · Cortex", "#a78bfa"),
    (c4, "SOAR",      "DFIR-IRIS",    "#f59e0b"),
    (c5, "Memory",    "FAISS",        "#06b6d4"),
]:
    col.markdown(
        f"<div class='stat-card'>"
        f"<div class='stat-label'>{label}</div>"
        f"<div style='font-size:0.9rem;font-weight:600;color:{colour}'>{value}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

st.markdown("<br>", unsafe_allow_html=True)

# How it works
st.markdown("#### How a hunt works")
steps = [
    ("01", "Pull", "Wazuh live alerts or synthetic data", "#3b82f6"),
    ("02", "Detect", "Sigma + YARA rules tag MITRE techniques", "#8b5cf6"),
    ("03", "Reason", "4 AI agents analyse in parallel via phi3:latest", "#06b6d4"),
    ("04", "Enrich", "MISP · OpenCTI · Cortex IOC enrichment", "#f59e0b"),
    ("05", "Debate", "AutoGen GroupChat if agents disagree", "#ec4899"),
    ("06", "Verdict", "Weighted scoring → benign / suspicious / malicious", "#22c55e"),
]

cols = st.columns(6)
for col, (num, title, desc, colour) in zip(cols, steps):
    col.markdown(
        f"<div style='background:#111827;border:1px solid #1e2a45;border-top:2px solid {colour};"
        f"border-radius:8px;padding:12px;height:110px'>"
        f"<div style='font-size:0.65rem;color:#334155;font-weight:700;letter-spacing:0.1em'>{num}</div>"
        f"<div style='font-size:0.85rem;font-weight:600;color:#f1f5f9;margin:4px 0 2px'>{title}</div>"
        f"<div style='font-size:0.72rem;color:#475569;line-height:1.4'>{desc}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

st.markdown("<br>", unsafe_allow_html=True)
st.markdown(
    "<div style='text-align:center;color:#334155;font-size:0.8rem'>"
    "Navigate to <strong style='color:#3b82f6'>Hunt</strong> in the sidebar to run your first threat hunt"
    "</div>",
    unsafe_allow_html=True,
)
