"""
ui/pages/1_hunt.py — Live threat hunt console.
"""

import sys, os, time
import streamlit as st

_SOC_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _SOC_ROOT not in sys.path:
    sys.path.insert(0, _SOC_ROOT)

from ui.theme import inject_theme

st.set_page_config(
    page_title="Hunt | SOC Threat Hunter",
    page_icon="🛡",
    layout="wide",
)
inject_theme()


@st.cache_resource(show_spinner="Initialising AI agents...")
def _get_coordinator():
    from agents.coordinator import HuntCoordinator
    return HuntCoordinator()


# ── Header ────────────────────────────────────────────────────────────────────
st.markdown(
    "<div class='page-header'><h1 style='margin:0'>Threat Hunt Console</h1></div>"
    "<p class='page-subtitle'>Trigger the full multi-agent pipeline against live or synthetic telemetry</p>",
    unsafe_allow_html=True,
)

# ── Controls ──────────────────────────────────────────────────────────────────
col_left, col_right = st.columns([3, 1])

with col_left:
    hypothesis = st.text_area(
        "Threat hypothesis",
        placeholder="e.g. 'Possible LSASS dump from WORKSTATION-01' — leave blank to pull live alerts",
        height=90,
        label_visibility="collapsed",
    )

with col_right:
    use_synthetic = st.checkbox("Synthetic data", value=True,
                                help="Use synthetic alerts (safe for demo)")
    n_alerts = st.slider("Alerts", 3, 10, 5, label_visibility="visible")

run_btn = st.button("Run Hunt", type="primary", use_container_width=True)

# ── Hunt ──────────────────────────────────────────────────────────────────────
if run_btn:
    coordinator = _get_coordinator()

    _progress = st.progress(0, text="Fetching alerts...")
    _status   = st.empty()

    with st.spinner("Agents hunting — this takes ~2 minutes..."):
        t0 = time.monotonic()
        _status.markdown(
            "<div style='color:#475569;font-size:0.85rem'>Running detection rules and dispatching agents...</div>",
            unsafe_allow_html=True,
        )
        try:
            result  = coordinator.run_hunt(
                hypothesis=hypothesis.strip() or "",
                use_synthetic=use_synthetic,
                n_alerts=n_alerts,
            )
            elapsed = time.monotonic() - t0
            _progress.progress(100, text="Complete")
            _status.empty()
        except Exception as exc:
            st.error(f"Hunt failed: {exc}")
            st.stop()

    # ── Result header ─────────────────────────────────────────────────────────
    st.markdown("---")

    VERDICT_COLOUR = {
        "malicious":  "#ef4444",
        "suspicious": "#f59e0b",
        "benign":     "#22c55e",
    }
    VERDICT_BG = {
        "malicious":  "#1f0a0a",
        "suspicious": "#1f150a",
        "benign":     "#0a1f0f",
    }
    vc = VERDICT_COLOUR.get(result.verdict, "#94a3b8")
    vb = VERDICT_BG.get(result.verdict, "#111827")

    # Big verdict banner
    st.markdown(
        f"<div style='background:{vb};border:1px solid {vc}33;border-left:4px solid {vc};"
        f"border-radius:8px;padding:20px 24px;margin-bottom:16px;display:flex;"
        f"align-items:center;gap:24px'>"
        f"<div>"
        f"<div style='font-size:0.7rem;text-transform:uppercase;letter-spacing:0.1em;color:#475569'>Verdict</div>"
        f"<div style='font-size:2rem;font-weight:800;color:{vc};letter-spacing:-0.02em'>"
        f"{result.verdict.upper()}</div>"
        f"</div>"
        f"<div style='flex:1'>"
        f"<div style='background:#0a0f1e;border:1px solid #1e2a45;border-radius:4px;height:10px;overflow:hidden'>"
        f"<div style='background:{vc};width:{int(result.score*100)}%;height:100%;transition:width 0.8s'></div>"
        f"</div>"
        f"<div style='font-size:0.75rem;color:#475569;margin-top:4px'>Confidence: {result.score:.3f}</div>"
        f"</div>"
        f"<div style='text-align:right'>"
        f"<div style='font-size:0.7rem;color:#475569'>Duration</div>"
        f"<div style='font-weight:600;color:#94a3b8'>{elapsed:.0f}s</div>"
        f"</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    # MITRE technique badges
    if result.mitre_techniques:
        badges = "".join(
            f"<span class='technique-badge'>{t}</span>"
            for t in result.mitre_techniques
        )
        st.markdown(
            f"<div style='margin-bottom:16px'>"
            f"<span style='font-size:0.7rem;color:#475569;text-transform:uppercase;"
            f"letter-spacing:0.08em;margin-right:8px'>MITRE ATT&CK</span>{badges}"
            f"</div>",
            unsafe_allow_html=True,
        )

    # ── Agent findings ────────────────────────────────────────────────────────
    st.markdown("#### Agent Findings")

    AGENT_COLOUR = {
        "endpoint": "#3b82f6",
        "network":  "#8b5cf6",
        "identity": "#06b6d4",
        "intel":    "#f59e0b",
    }
    AGENT_ICON = {
        "endpoint": "Endpoint",
        "network":  "Network",
        "identity": "Identity",
        "intel":    "Intel",
    }

    for finding in result.findings:
        ac = AGENT_COLOUR.get(finding.agent_name, "#64748b")
        conf_pct = int(finding.confidence * 100)

        with st.expander(
            f"{AGENT_ICON.get(finding.agent_name, finding.agent_name).upper()} AGENT"
            f"  ·  {conf_pct}% confidence  ·  {finding.mitre_technique}",
            expanded=finding.confidence > 0.7,
        ):
            # Confidence mini-bar
            st.markdown(
                f"<div style='background:#0a0f1e;border:1px solid #1e2a45;border-radius:3px;"
                f"height:4px;margin-bottom:12px;overflow:hidden'>"
                f"<div style='background:{ac};width:{conf_pct}%;height:100%'></div>"
                f"</div>",
                unsafe_allow_html=True,
            )

            st.markdown(
                f"<div style='color:#cbd5e1;font-size:0.875rem;line-height:1.6;margin-bottom:12px'>"
                f"{finding.summary}</div>",
                unsafe_allow_html=True,
            )

            st.markdown(
                f"<div style='background:#0f172a;border:1px solid #1e2a45;border-left:3px solid #3b82f6;"
                f"border-radius:4px;padding:8px 12px;font-size:0.8rem;color:#94a3b8'>"
                f"<strong style='color:#60a5fa'>Recommended:</strong> {finding.recommended_action}"
                f"</div>",
                unsafe_allow_html=True,
            )

            if finding.iocs:
                st.markdown(
                    f"<div style='margin-top:12px;font-size:0.7rem;color:#475569;"
                    f"text-transform:uppercase;letter-spacing:0.08em;margin-bottom:6px'>"
                    f"Extracted IOCs ({len(finding.iocs)})</div>",
                    unsafe_allow_html=True,
                )
                ioc_data = [
                    {"Value": ioc.value[:60], "Type": ioc.type,
                     "Confidence": f"{ioc.confidence:.2f}", "Source": ioc.source}
                    for ioc in finding.iocs[:10]
                ]
                st.dataframe(ioc_data, use_container_width=True, hide_index=True)

    # ── TheHive notification ──────────────────────────────────────────────────
    if result.verdict in ("malicious", "suspicious"):
        vc2 = "#ef4444" if result.verdict == "malicious" else "#f59e0b"
        label = "MALICIOUS VERDICT" if result.verdict == "malicious" else "SUSPICIOUS VERDICT"
        st.markdown(
            f"<div style='margin-top:16px;background:#0f172a;border:1px solid {vc2}33;"
            f"border-left:3px solid {vc2};border-radius:6px;padding:12px 16px;"
            f"font-size:0.85rem;color:#94a3b8'>"
            f"<strong style='color:{vc2}'>{label}</strong> — "
            f"Investigation case created in TheHive. "
            f"<a href='http://localhost:9000' target='_blank' "
            f"style='color:#3b82f6;text-decoration:none'>Open TheHive →</a>"
            f"</div>",
            unsafe_allow_html=True,
        )

    st.session_state["last_result"]  = result
    st.session_state["last_hunt_id"] = result.hunt_id
