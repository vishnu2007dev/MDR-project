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
    padding-top: 1.2rem !important;
    padding-bottom: 2rem !important;
    max-width: 1400px !important;
}

/* Hide Streamlit chrome for a cleaner SOC console feel */
#MainMenu { visibility: hidden; }
footer { visibility: hidden; }
header[data-testid="stHeader"] {
    background: transparent !important;
    border-bottom: none !important;
}

/* ── Sidebar brand ─────────────────────────────────────────────────────────── */
.sidebar-brand { padding: 4px 0 12px; }
.sidebar-brand-title {
    font-size: 1.05rem;
    font-weight: 700;
    color: #f1f5f9 !important;
    letter-spacing: -0.01em;
}
.sidebar-brand-sub {
    font-size: 0.72rem;
    color: #475569 !important;
    margin-top: 2px;
}
.sidebar-section-label {
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: #334155;
    margin-bottom: 8px;
}
.sidebar-stack {
    font-size: 0.72rem;
    color: #475569;
    line-height: 1.85;
}
.sidebar-accent { color: #3b82f6; }

/* ── Workflow stepper ──────────────────────────────────────────────────────── */
.workflow-bar {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 12px;
    margin-bottom: 20px;
}
.wf-step {
    display: flex;
    align-items: center;
    gap: 12px;
    background: #111827;
    border: 1px solid #1e2a45;
    border-radius: 8px;
    padding: 12px 14px;
    transition: border-color 0.2s;
}
.wf-step.wf-active {
    border-color: #3b82f6;
    background: #0f1a2e;
    box-shadow: 0 0 0 1px #3b82f622;
}
.wf-step.wf-done { border-color: #22c55e44; }
.wf-step.wf-pending { opacity: 0.55; }
.wf-num {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.75rem;
    font-weight: 700;
    flex-shrink: 0;
    background: #1e2a45;
    color: #64748b;
}
.wf-active .wf-num { background: #3b82f6; color: #fff; }
.wf-done .wf-num { background: #22c55e22; color: #22c55e; border: 1px solid #22c55e44; }
.wf-title { font-size: 0.82rem; font-weight: 600; color: #e2e8f0; }
.wf-desc { font-size: 0.7rem; color: #475569; margin-top: 1px; }

/* ── Panel headers ─────────────────────────────────────────────────────────── */
.panel-head {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 10px;
    padding-bottom: 8px;
    border-bottom: 1px solid #1e2a45;
}
.panel-title {
    font-size: 0.95rem;
    font-weight: 600;
    color: #e2e8f0;
}
.panel-badge {
    font-size: 0.65rem;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 4px;
    border: 1px solid;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}

/* ── Control panel card ────────────────────────────────────────────────────── */
.control-panel {
    background: #111827;
    border: 1px solid #1e2a45;
    border-radius: 10px;
    padding: 16px 18px;
    margin-bottom: 16px;
}

/* ── Agent grid cards ──────────────────────────────────────────────────────── */
.agent-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px;
}
.agent-mini-card {
    background: #0f172a;
    border: 1px solid #1e2a45;
    border-radius: 8px;
    padding: 12px 14px;
    border-top: 2px solid var(--agent-colour, #3b82f6);
}
.agent-mini-name {
    font-size: 0.68rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #64748b;
    margin-bottom: 6px;
}
.agent-mini-conf {
    font-size: 1.1rem;
    font-weight: 700;
    margin-bottom: 4px;
}
.agent-mini-tech {
    font-family: ui-monospace, monospace;
    font-size: 0.7rem;
    color: #60a5fa;
    margin-bottom: 8px;
}
.agent-mini-summary {
    font-size: 0.78rem;
    color: #94a3b8;
    line-height: 1.45;
    display: -webkit-box;
    -webkit-line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
}

/* ── IOC chip row ──────────────────────────────────────────────────────────── */
.ioc-chip-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin: 12px 0 16px;
}
.ioc-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: #0f172a;
    border: 1px solid #1e2a45;
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 0.78rem;
}
.ioc-chip-type {
    font-size: 0.62rem;
    font-weight: 700;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: 3px;
}
.ioc-chip-value {
    font-family: ui-monospace, monospace;
    color: #e2e8f0;
}

/* ── Results layout sections ───────────────────────────────────────────────── */
.results-section {
    background: #111827;
    border: 1px solid #1e2a45;
    border-radius: 10px;
    padding: 16px 18px;
    margin-bottom: 14px;
    height: 100%;
}

/* ── Hero (home page) ──────────────────────────────────────────────────────── */
.hero-banner {
    background: linear-gradient(135deg, #0f1a2e 0%, #111827 50%, #0a0f1e 100%);
    border: 1px solid #1e2a45;
    border-radius: 12px;
    padding: 28px 32px;
    margin-bottom: 24px;
}
.hero-title {
    font-size: 1.5rem;
    font-weight: 800;
    color: #f1f5f9;
    letter-spacing: -0.02em;
    margin-bottom: 8px;
}
.hero-sub {
    font-size: 0.9rem;
    color: #64748b;
    line-height: 1.5;
    max-width: 560px;
}

/* ── Live agent pipeline track ───────────────────────────────────────────────── */
.pipeline-panel {
    background: #111827;
    border: 1px solid #1e2a45;
    border-radius: 10px;
    padding: 16px 18px;
    margin-bottom: 16px;
}
.pipeline-track {
    display: flex;
    align-items: center;
    gap: 0;
    overflow-x: auto;
    padding: 8px 0 14px;
    margin-bottom: 12px;
}
.pipeline-node {
    display: flex;
    flex-direction: column;
    align-items: center;
    min-width: 72px;
    flex-shrink: 0;
}
.pipeline-dot {
    width: 32px;
    height: 32px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.65rem;
    font-weight: 700;
    border: 2px solid #1e2a45;
    background: #0a0f1e;
    color: #475569;
    transition: all 0.25s;
}
.pipeline-node.done .pipeline-dot {
    background: #22c55e22;
    border-color: #22c55e;
    color: #22c55e;
}
.pipeline-node.active .pipeline-dot {
    background: #3b82f6;
    border-color: #60a5fa;
    color: #fff;
    box-shadow: 0 0 12px #3b82f666;
    animation: pipeline-pulse 1.5s ease-in-out infinite;
}
.pipeline-node.pending .pipeline-dot { opacity: 0.45; }
.pipeline-label {
    font-size: 0.62rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #64748b;
    margin-top: 6px;
    text-align: center;
}
.pipeline-node.active .pipeline-label { color: #60a5fa; }
.pipeline-node.done .pipeline-label { color: #94a3b8; }
.pipeline-connector {
    flex: 1;
    min-width: 12px;
    height: 2px;
    background: #1e2a45;
    margin: 0 2px 18px;
}
.pipeline-connector.done { background: #22c55e55; }
@keyframes pipeline-pulse {
    0%, 100% { box-shadow: 0 0 8px #3b82f644; }
    50% { box-shadow: 0 0 16px #3b82f699; }
}
.pipeline-log {
    background: #0f172a;
    border: 1px solid #1e2a45;
    border-radius: 8px;
    padding: 12px 14px;
    font-family: ui-monospace, Consolas, monospace;
    font-size: 0.78rem;
    line-height: 1.55;
    color: #94a3b8;
    max-height: 220px;
    overflow: auto;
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
