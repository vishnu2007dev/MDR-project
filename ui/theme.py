"""
ui/theme.py — Global CSS theme injected into every page.

Call inject_theme() as the first thing in every page file after set_page_config().
This overrides Streamlit's default styling with a professional dark SOC palette.

Design choices:
  - Deep navy background (#0a0f1e) — matches real SOC terminal environments
  - Accent blue (#3b82f6) — readable, not aggressive
  - Status colours: red/amber/green for malicious/suspicious/benign
  - Monospace font for IDs, hashes, technique tags
  - Flat cards with subtle borders — no shadows, no gradients (looks cleaner)
  - Compact metrics — more data per screen
"""

import streamlit as st


def inject_theme() -> None:
    """Inject the global CSS stylesheet into the current Streamlit page."""
    st.markdown(_CSS, unsafe_allow_html=True)


_CSS = """
<style>
/* ── Base ──────────────────────────────────────────────────────────────────── */
html, body, [data-testid="stAppViewContainer"] {
    background-color: #0a0f1e !important;
    color: #e2e8f0 !important;
}

[data-testid="stSidebar"] {
    background-color: #0d1424 !important;
    border-right: 1px solid #1e2a45 !important;
}

[data-testid="stSidebar"] * {
    color: #94a3b8 !important;
}

[data-testid="stSidebar"] strong {
    color: #e2e8f0 !important;
}

/* ── Headers ───────────────────────────────────────────────────────────────── */
h1 { color: #f1f5f9 !important; font-size: 1.6rem !important; font-weight: 700 !important; letter-spacing: -0.02em; }
h2 { color: #e2e8f0 !important; font-size: 1.2rem !important; font-weight: 600 !important; }
h3 { color: #cbd5e1 !important; font-size: 1rem !important;   font-weight: 600 !important; }

/* ── Metric cards ──────────────────────────────────────────────────────────── */
[data-testid="metric-container"] {
    background-color: #111827 !important;
    border: 1px solid #1e2a45 !important;
    border-radius: 8px !important;
    padding: 16px !important;
}

[data-testid="stMetricValue"] {
    color: #f1f5f9 !important;
    font-size: 1.6rem !important;
    font-weight: 700 !important;
}

[data-testid="stMetricLabel"] {
    color: #64748b !important;
    font-size: 0.75rem !important;
    text-transform: uppercase !important;
    letter-spacing: 0.06em !important;
}

/* ── Buttons ───────────────────────────────────────────────────────────────── */
[data-testid="baseButton-primary"] {
    background-color: #3b82f6 !important;
    border: none !important;
    color: #ffffff !important;
    font-weight: 600 !important;
    border-radius: 6px !important;
    transition: background 0.2s !important;
}

[data-testid="baseButton-primary"]:hover {
    background-color: #2563eb !important;
}

[data-testid="baseButton-secondary"] {
    background-color: transparent !important;
    border: 1px solid #1e2a45 !important;
    color: #94a3b8 !important;
    border-radius: 6px !important;
}

/* ── Input fields ──────────────────────────────────────────────────────────── */
[data-testid="stTextArea"] textarea,
[data-testid="stTextInput"] input {
    background-color: #111827 !important;
    border: 1px solid #1e2a45 !important;
    color: #e2e8f0 !important;
    border-radius: 6px !important;
}

/* ── Expanders ─────────────────────────────────────────────────────────────── */
[data-testid="stExpander"] {
    background-color: #111827 !important;
    border: 1px solid #1e2a45 !important;
    border-radius: 8px !important;
}

[data-testid="stExpander"] summary {
    color: #cbd5e1 !important;
    font-weight: 500 !important;
}

/* ── Dataframes / Tables ───────────────────────────────────────────────────── */
[data-testid="stDataFrame"] {
    border: 1px solid #1e2a45 !important;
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
    border-color: #1e2a45 !important;
    margin: 1rem 0 !important;
}

/* ── Progress bar ──────────────────────────────────────────────────────────── */
[data-testid="stProgress"] > div > div {
    background-color: #1e2a45 !important;
    border-radius: 4px !important;
}

/* ── Selectbox / Slider ────────────────────────────────────────────────────── */
[data-testid="stSelectbox"] > div,
[data-testid="stSlider"] {
    color: #e2e8f0 !important;
}

/* ── Sidebar nav links ─────────────────────────────────────────────────────── */
[data-testid="stSidebarNavLink"] {
    border-radius: 6px !important;
    margin: 2px 0 !important;
}

[data-testid="stSidebarNavLink"][aria-selected="true"] {
    background-color: #1e3a5f !important;
    color: #60a5fa !important;
}

/* ── Spinner ───────────────────────────────────────────────────────────────── */
[data-testid="stSpinner"] {
    color: #3b82f6 !important;
}

/* ── Verdict badge helpers (used via st.markdown unsafe_allow_html) ─────────── */
.verdict-malicious  { color: #ef4444; font-weight: 700; font-size: 1.1rem; }
.verdict-suspicious { color: #f59e0b; font-weight: 700; font-size: 1.1rem; }
.verdict-benign     { color: #22c55e; font-weight: 700; font-size: 1.1rem; }

.technique-badge {
    display: inline-block;
    background: #1e3a5f;
    color: #60a5fa;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-family: monospace;
    margin: 2px;
    border: 1px solid #2563eb33;
}

.stat-card {
    background: #111827;
    border: 1px solid #1e2a45;
    border-radius: 8px;
    padding: 16px 20px;
    margin-bottom: 8px;
}

.stat-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #475569;
    margin-bottom: 4px;
}

.stat-value {
    font-size: 1.4rem;
    font-weight: 700;
    color: #f1f5f9;
}

.agent-card {
    background: #0f172a;
    border: 1px solid #1e2a45;
    border-left: 3px solid #3b82f6;
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
}

.ioc-tag {
    display: inline-block;
    background: #1a1f2e;
    color: #94a3b8;
    padding: 1px 6px;
    border-radius: 3px;
    font-size: 11px;
    font-family: monospace;
    margin: 1px;
    border: 1px solid #1e2a45;
}

/* ── Main content area padding ─────────────────────────────────────────────── */
.main .block-container {
    padding-top: 1.5rem !important;
    max-width: 1200px !important;
}

/* ── Caption text ──────────────────────────────────────────────────────────── */
small, [data-testid="stCaptionContainer"] {
    color: #475569 !important;
}

/* ── Checkbox ──────────────────────────────────────────────────────────────── */
[data-testid="stCheckbox"] label {
    color: #94a3b8 !important;
}

/* ── Page title separator line ─────────────────────────────────────────────── */
.page-header {
    border-bottom: 1px solid #1e2a45;
    padding-bottom: 12px;
    margin-bottom: 20px;
}

.page-subtitle {
    color: #475569;
    font-size: 0.875rem;
    margin-top: -8px;
    margin-bottom: 16px;
}
</style>
"""
