"""
ui/pages/2_cases.py — Hunt history and DFIR-IRIS case browser.
"""

import sys, os
import streamlit as st

_SOC_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _SOC_ROOT not in sys.path:
    sys.path.insert(0, _SOC_ROOT)

from ui.theme import inject_theme

st.set_page_config(page_title="Cases | SOC Threat Hunter", page_icon="🛡", layout="wide")
inject_theme()


@st.cache_resource(show_spinner=False)
def _get_metrics_db():
    from data.metrics import MetricsDB
    return MetricsDB()

@st.cache_resource(show_spinner=False)
def _get_iris():
    from soar.iris_client import IrisClient
    return IrisClient()


st.markdown(
    "<div class='page-header'><h1 style='margin:0'>Cases</h1></div>"
    "<p class='page-subtitle'>Hunt history, DFIR-IRIS investigation cases, and analyst quality ratings</p>",
    unsafe_allow_html=True,
)

if st.button("Refresh", type="secondary"):
    st.cache_resource.clear()
    st.rerun()

metrics_db = _get_metrics_db()
iris    = _get_iris()
summary    = metrics_db.get_summary()
records    = metrics_db.get_recent(n=50)

# ── Summary KPIs ──────────────────────────────────────────────────────────────
if summary["total_hunts"] > 0:
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    kpis = [
        (c1, "Total Hunts",    str(summary["total_hunts"]),          "#3b82f6"),
        (c2, "Malicious",      str(summary["malicious_count"]),      "#ef4444"),
        (c3, "Suspicious",     str(summary["suspicious_count"]),     "#f59e0b"),
        (c4, "Benign",         str(summary["benign_count"]),         "#22c55e"),
        (c5, "Avg Score",      f"{int(round(summary['avg_score'] * 100))}%", "#a78bfa"),
        (c6, "Debate Rate",    f"{summary['debate_rate']:.0%}",      "#06b6d4"),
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

# ── Hunt history table ────────────────────────────────────────────────────────
st.markdown("#### Recent Hunts")

if not records:
    st.markdown(
        "<div style='background:#111827;border:1px solid #1e2a45;border-radius:8px;"
        "padding:32px;text-align:center;color:#334155'>No hunts recorded yet. "
        "Run a hunt from the Hunt page.</div>",
        unsafe_allow_html=True,
    )
else:
    VERDICT_COLOUR = {"malicious": "#ef4444", "suspicious": "#f59e0b", "benign": "#22c55e"}

    display = []
    for r in records:
        vc = VERDICT_COLOUR.get(r["verdict"], "#94a3b8")
        display.append({
            "Hunt ID":    r["hunt_id"],
            "Time":       r["timestamp"][:16].replace("T", " "),
            "Verdict":    r["verdict"].upper(),
            "Score":      int(round(r["score"] * 100)),
            "Avg Conf":   f"{int(round(r['avg_confidence'] * 100))}%",
            "Techniques": r["mitre_count"],
            "Duration":   f"{r['duration_s']:.0f}s",
            "Debate":     "Yes" if r["debate_triggered"] else "No",
            "Quality":    r["reasoning_quality"] or "—",
        })

    st.dataframe(
        display,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Score": st.column_config.ProgressColumn(
                "Score %", min_value=0, max_value=100, format="%d%%"
            ),
        },
    )

    # Quality rating
    st.markdown("---")
    st.markdown("#### Rate Agent Reasoning Quality")
    st.markdown(
        "<p style='color:#475569;font-size:0.8rem'>Score a hunt for your evaluation report (1=poor · 5=excellent)</p>",
        unsafe_allow_html=True,
    )
    rc1, rc2, rc3 = st.columns([2, 1, 1])
    with rc1:
        selected = st.selectbox("Hunt", [r["Hunt ID"] for r in display], label_visibility="collapsed")
    with rc2:
        quality  = st.slider("Quality", 1, 5, 3, label_visibility="collapsed")
    with rc3:
        if st.button("Save Rating", type="primary", use_container_width=True):
            full_id = next(
                (r["hunt_id"] for r in records if r["hunt_id"].startswith(selected)),
                selected,
            )
            ok = metrics_db.update_reasoning_quality(full_id, quality)
            if ok:
                st.success(f"Saved {quality}/5")
                st.cache_resource.clear()
            else:
                st.error("Could not save")

# ── DFIR-IRIS cases ───────────────────────────────────────────────────────────
st.markdown("---")
st.markdown("#### DFIR-IRIS Investigation Cases")

if not iris.is_available():
    st.markdown(
        "<div style='background:#1f0a0a;border:1px solid #ef444433;border-radius:6px;"
        "padding:12px 16px;font-size:0.85rem;color:#94a3b8'>"
        "DFIR-IRIS not reachable — check IRIS_URL and IRIS_API_KEY in .env. "
        f"<a href='{iris.ui_url}' style='color:#3b82f6'>Open IRIS →</a>"
        "</div>",
        unsafe_allow_html=True,
    )
else:
    cases = iris.list_recent_cases(20)
    if not cases:
        st.markdown(
            "<div style='background:#111827;border:1px solid #1e2a45;border-radius:6px;"
            "padding:12px 16px;font-size:0.85rem;color:#475569'>"
            "No cases yet. A malicious/suspicious verdict creates one automatically."
            "</div>",
            unsafe_allow_html=True,
        )
    else:
        rows = []
        for c in cases:
            rows.append({
                "ID":       c.get("_id", "?"),
                "Title":    c.get("title", "")[:70],
                "Status":   c.get("status", "?"),
                "Owner":    c.get("owner", ""),
                "SOC ID":   ", ".join(c.get("tags", [])[:1]),
                "Opened":   str(c.get("_createdAt", ""))[:10],
            })
        st.dataframe(rows, use_container_width=True, hide_index=True)
        st.markdown(
            f"<a href='{iris.ui_url}' target='_blank' "
            "style='font-size:0.8rem;color:#3b82f6;text-decoration:none'>"
            "Open DFIR-IRIS dashboard →</a>",
            unsafe_allow_html=True,
        )
