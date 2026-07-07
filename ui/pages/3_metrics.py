"""
ui/pages/3_metrics.py — Evaluation metrics and detection accuracy charts.
"""

import sys, os
import streamlit as st

_SOC_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _SOC_ROOT not in sys.path:
    sys.path.insert(0, _SOC_ROOT)

from ui.theme import inject_theme

st.set_page_config(page_title="Metrics | SOC Threat Hunter", page_icon="🛡", layout="wide")
inject_theme()

try:
    import plotly.express as px
    import plotly.graph_objects as go
    _PLOTLY = True
except ImportError:
    _PLOTLY = False

# Dark plotly theme to match the UI
_PLOTLY_LAYOUT = dict(
    paper_bgcolor="#0a0f1e",
    plot_bgcolor="#111827",
    font_color="#94a3b8",
    font_size=12,
    title_font_color="#e2e8f0",
    xaxis=dict(gridcolor="#1e2a45", linecolor="#1e2a45", zerolinecolor="#1e2a45"),
    yaxis=dict(gridcolor="#1e2a45", linecolor="#1e2a45", zerolinecolor="#1e2a45"),
    margin=dict(l=40, r=20, t=40, b=40),
)


@st.cache_resource(show_spinner=False)
def _get_metrics_db():
    from data.metrics import MetricsDB
    return MetricsDB()


st.markdown(
    "<div class='page-header'><h1 style='margin:0'>Metrics</h1></div>"
    "<p class='page-subtitle'>Detection accuracy, false positive rate, and agent performance — evaluation evidence</p>",
    unsafe_allow_html=True,
)

if st.button("Refresh", type="secondary"):
    st.cache_resource.clear()
    st.rerun()

metrics_db = _get_metrics_db()
summary    = metrics_db.get_summary()
records    = metrics_db.get_recent(n=200)

if summary["total_hunts"] == 0:
    st.markdown(
        "<div style='background:#111827;border:1px solid #1e2a45;border-radius:8px;"
        "padding:48px;text-align:center;color:#334155'>No hunt data yet. "
        "Run some hunts from the Hunt page.</div>",
        unsafe_allow_html=True,
    )
    st.stop()

# ── KPI row ───────────────────────────────────────────────────────────────────
c1, c2, c3, c4, c5, c6 = st.columns(6)
acc = summary["detection_accuracy"]
kpis = [
    (c1, "Total Hunts",       str(summary["total_hunts"]),                         "#3b82f6"),
    (c2, "Avg Confidence",    f"{summary['avg_confidence']:.2f}",                  "#a78bfa"),
    (c3, "Avg Duration",      f"{summary['avg_duration_s']:.0f}s",                 "#06b6d4"),
    (c4, "Detection Acc.",    f"{acc:.0%}" if acc is not None else "N/A",           "#22c55e"),
    (c5, "False Pos. Rate",   f"{summary['false_positive_rate']:.1%}",             "#ef4444"),
    (c6, "Debate Rate",       f"{summary['debate_rate']:.1%}",                     "#f59e0b"),
]
for col, label, val, colour in kpis:
    col.markdown(
        f"<div class='stat-card'>"
        f"<div class='stat-label'>{label}</div>"
        f"<div class='stat-value' style='color:{colour}'>{val}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

st.markdown("---")

if not _PLOTLY:
    st.warning("Install plotly (`pip install plotly`) for interactive charts.")
    st.stop()

# ── Row 1: Verdict pie + Score over time ──────────────────────────────────────
r1c1, r1c2 = st.columns([1, 2])

with r1c1:
    fig_pie = go.Figure(go.Pie(
        labels=["Malicious", "Suspicious", "Benign"],
        values=[summary["malicious_count"], summary["suspicious_count"], summary["benign_count"]],
        marker_colors=["#ef4444", "#f59e0b", "#22c55e"],
        hole=0.55,
        textfont_size=12,
    ))
    fig_pie.update_layout(
        title="Verdict Distribution",
        showlegend=True,
        legend=dict(orientation="h", y=-0.1, font_color="#94a3b8"),
        **_PLOTLY_LAYOUT,
    )
    st.plotly_chart(fig_pie, use_container_width=True)

with r1c2:
    if len(records) >= 2:
        COLOUR_MAP = {"malicious": "#ef4444", "suspicious": "#f59e0b", "benign": "#22c55e"}
        fig_line = go.Figure()
        for verdict, colour in COLOUR_MAP.items():
            subset = [r for r in records if r["verdict"] == verdict]
            if subset:
                fig_line.add_trace(go.Scatter(
                    x=[r["timestamp"][:16] for r in subset],
                    y=[r["score"] for r in subset],
                    mode="lines+markers",
                    name=verdict.capitalize(),
                    line=dict(color=colour, width=2),
                    marker=dict(size=6),
                ))
        fig_line.add_hline(y=0.60, line_dash="dot", line_color="#ef444466",
                           annotation_text="Malicious threshold")
        fig_line.add_hline(y=0.30, line_dash="dot", line_color="#f59e0b66",
                           annotation_text="Suspicious threshold")
        fig_line.update_layout(
            title="Confidence Score Over Time",
            yaxis_title="Score",
            xaxis_title="Timestamp",
            **_PLOTLY_LAYOUT,
        )
        st.plotly_chart(fig_line, use_container_width=True)

# ── Row 2: Confidence histogram + Duration bar ────────────────────────────────
r2c1, r2c2 = st.columns(2)

with r2c1:
    conf_values = [r["avg_confidence"] for r in records if r["avg_confidence"] > 0]
    if conf_values:
        fig_hist = go.Figure(go.Histogram(
            x=conf_values, nbinsx=20,
            marker_color="#3b82f6", opacity=0.8,
        ))
        fig_hist.add_vline(x=0.60, line_dash="dot", line_color="#ef4444",
                           annotation_text="0.60")
        fig_hist.add_vline(x=0.30, line_dash="dot", line_color="#f59e0b",
                           annotation_text="0.30")
        fig_hist.update_layout(
            title="Agent Confidence Distribution",
            xaxis_title="Avg Confidence",
            yaxis_title="Hunt Count",
            **_PLOTLY_LAYOUT,
        )
        st.plotly_chart(fig_hist, use_container_width=True)

with r2c2:
    dur_records = [r for r in records if r.get("duration_s", 0) > 0]
    if len(dur_records) >= 2:
        fig_dur = go.Figure(go.Bar(
            x=[r["timestamp"][:10] for r in dur_records],
            y=[r["duration_s"] for r in dur_records],
            marker_color="#a78bfa",
            opacity=0.8,
        ))
        fig_dur.update_layout(
            title="Hunt Duration (seconds)",
            xaxis_title="Date",
            yaxis_title="Seconds",
            **_PLOTLY_LAYOUT,
        )
        st.plotly_chart(fig_dur, use_container_width=True)

# ── Reasoning quality ─────────────────────────────────────────────────────────
scored = [r for r in records if r.get("reasoning_quality", 0) and r["reasoning_quality"] > 0]
if scored:
    st.markdown("---")
    avg_q = sum(r["reasoning_quality"] for r in scored) / len(scored)
    st.markdown(
        f"<div style='margin-bottom:12px'>"
        f"<span style='font-size:0.7rem;color:#475569;text-transform:uppercase;"
        f"letter-spacing:0.08em'>Avg Reasoning Quality</span> "
        f"<span style='font-size:1.4rem;font-weight:700;color:#22c55e'>{avg_q:.1f}</span>"
        f"<span style='color:#475569'> / 5</span>"
        f"</div>",
        unsafe_allow_html=True,
    )
    fig_q = go.Figure(go.Bar(
        x=[r["hunt_id"] for r in scored],
        y=[r["reasoning_quality"] for r in scored],
        marker_color=["#22c55e" if r["reasoning_quality"] >= 4
                      else "#f59e0b" if r["reasoning_quality"] >= 3
                      else "#ef4444" for r in scored],
        opacity=0.85,
    ))
    fig_q.update_layout(
        title="Analyst Reasoning Quality Ratings (1–5)",
        xaxis_title="Hunt ID",
        yaxis_title="Score",
        yaxis_range=[0, 5.2],
        **_PLOTLY_LAYOUT,
    )
    st.plotly_chart(fig_q, use_container_width=True)

st.markdown(
    "<p style='text-align:center;color:#1e2a45;font-size:0.75rem;margin-top:24px'>"
    "Metrics auto-recorded after every hunt · Rate quality in the Cases page</p>",
    unsafe_allow_html=True,
)
