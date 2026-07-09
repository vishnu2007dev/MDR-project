# sruthi and vishnu
import streamlit as st
def inject_theme() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)
_CSS = """
<style>
/* ── Base ──────────────────────────────────────────────────────────────────── */
html, body, [data-testid="stAppViewContainer"] {
    background-color:
    color:
}
[data-testid="stSidebar"] {
    background-color:
    border-right: 1px solid
}
[data-testid="stSidebar"] * {
    color:
}
[data-testid="stSidebar"] strong {
    color:
}
/* ── Headers ───────────────────────────────────────────────────────────────── */
h1 { color: #f1f5f9 !important; font-size: 1.6rem !important; font-weight: 700 !important; letter-spacing: -0.02em; }
h2 { color: #e2e8f0 !important; font-size: 1.2rem !important; font-weight: 600 !important; }
h3 { color: #cbd5e1 !important; font-size: 1rem !important;   font-weight: 600 !important; }
/* ── Metric cards ──────────────────────────────────────────────────────────── */
[data-testid="metric-container"] {
    background-color:
    border: 1px solid
    border-radius: 8px !important;
    padding: 16px !important;
}
[data-testid="stMetricValue"] {
    color:
    font-size: 1.6rem !important;
    font-weight: 700 !important;
}
[data-testid="stMetricLabel"] {
    color:
    font-size: 0.75rem !important;
    text-transform: uppercase !important;
    letter-spacing: 0.06em !important;
}
/* ── Buttons ───────────────────────────────────────────────────────────────── */
[data-testid="baseButton-primary"] {
    background-color:
    border: none !important;
    color:
    font-weight: 600 !important;
    border-radius: 6px !important;
    transition: background 0.2s !important;
}
[data-testid="baseButton-primary"]:hover {
    background-color:
}
[data-testid="baseButton-secondary"] {
    background-color: transparent !important;
    border: 1px solid
    color:
    border-radius: 6px !important;
}
/* ── Input fields ──────────────────────────────────────────────────────────── */
[data-testid="stTextArea"] textarea,
[data-testid="stTextInput"] input {
    background-color:
    border: 1px solid
    color:
    border-radius: 6px !important;
}
/* ── Expanders ─────────────────────────────────────────────────────────────── */
[data-testid="stExpander"] {
    background-color:
    border: 1px solid
    border-radius: 8px !important;
}
[data-testid="stExpander"] summary {
    color:
    font-weight: 500 !important;
}
/* ── Dataframes / Tables ───────────────────────────────────────────────────── */
[data-testid="stDataFrame"] {
    border: 1px solid
    border-radius: 8px !important;
    overflow: hidden !important;
}
/* ── Info / success / warning / error boxes ────────────────────────────────── */
[data-testid="stAlert"] {
    border-radius: 6px !important;
    border-left-width: 3px !important;
}
/* ── Dividers ──────────────────────────────────────────────────────────────── */
hr {
    border-color:
    margin: 1rem 0 !important;
}
/* ── Progress bar ──────────────────────────────────────────────────────────── */
[data-testid="stProgress"] > div > div {
    background-color:
    border-radius: 4px !important;
}
/* ── Selectbox / Slider ────────────────────────────────────────────────────── */
[data-testid="stSelectbox"] > div,
[data-testid="stSlider"] {
    color:
}
/* ── Sidebar nav links ─────────────────────────────────────────────────────── */
[data-testid="stSidebarNavLink"] {
    border-radius: 6px !important;
    margin: 2px 0 !important;
}
[data-testid="stSidebarNavLink"][aria-selected="true"] {
    background-color:
    color:
}
/* ── Spinner ───────────────────────────────────────────────────────────────── */
[data-testid="stSpinner"] {
    color:
}
/* ── Verdict badge helpers (used via st.markdown unsafe_allow_html) ─────────── */
.verdict-malicious  { color: #ef4444; font-weight: 700; font-size: 1.1rem; }
.verdict-suspicious { color: #f59e0b; font-weight: 700; font-size: 1.1rem; }
.verdict-benign     { color: #22c55e; font-weight: 700; font-size: 1.1rem; }
.technique-badge {
    display: inline-block;
    background:
    color:
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-family: monospace;
    margin: 2px;
    border: 1px solid
}
.stat-card {
    background:
    border: 1px solid
    border-radius: 8px;
    padding: 16px 20px;
    margin-bottom: 8px;
}
.stat-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color:
    margin-bottom: 4px;
}
.stat-value {
    font-size: 1.4rem;
    font-weight: 700;
    color:
}
.agent-card {
    background:
    border: 1px solid
    border-left: 3px solid
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
}
.ioc-tag {
    display: inline-block;
    background:
    color:
    padding: 1px 6px;
    border-radius: 3px;
    font-size: 11px;
    font-family: monospace;
    margin: 1px;
    border: 1px solid
}
/* ── Main content area padding ─────────────────────────────────────────────── */
.main .block-container {
    padding-top: 1.5rem !important;
    max-width: 1200px !important;
}
/* ── Caption text ──────────────────────────────────────────────────────────── */
small, [data-testid="stCaptionContainer"] {
    color:
}
/* ── Checkbox ──────────────────────────────────────────────────────────────── */
[data-testid="stCheckbox"] label {
    color:
}
/* ── Page title separator line ─────────────────────────────────────────────── */
.page-header {
    border-bottom: 1px solid
    padding-bottom: 12px;
    margin-bottom: 20px;
}
.page-subtitle {
    color:
    font-size: 0.875rem;
    margin-top: -8px;
    margin-bottom: 16px;
}
</style>
"""
