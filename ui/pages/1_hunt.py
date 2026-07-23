"""
ui/pages/1_hunt.py — Live threat hunt console.

Layout after a hunt:
  Left (~40%):  Input Preview — exact alerts + hypothesis passed to agents
  Right (~60%): Verdict + agent findings
  Bottom:       Actionable IOC list — copy values + recommended next steps
"""

from __future__ import annotations

import os
import sys
import time

import streamlit as st

_SOC_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _SOC_ROOT not in sys.path:
    sys.path.insert(0, _SOC_ROOT)

from ui.theme import inject_theme
from ui.components import render_page_header, render_workflow_stepper, render_panel_title

st.set_page_config(
    page_title="Hunt | SOC Threat Hunter",
    page_icon="🛡",
    layout="wide",
)
inject_theme()


# ── Remediation guidance (advisory only — no auto-execution) ─────────────────
_IOC_NEXT_STEPS: dict[str, str] = {
    "ip": (
        "Block or rate-limit this IP at the perimeter. "
        "Check which internal hosts talked to it. "
        "Attach as an IP IOC in DFIR-IRIS."
    ),
    "domain": (
        "DNS-block / sinkhole this domain. "
        "Search proxy and DNS logs for clients that resolved it. "
        "Attach as a domain IOC in DFIR-IRIS."
    ),
    "hash": (
        "Quarantine matching files on endpoints. "
        "Hunt for this hash in Wazuh FIM / EDR. "
        "Submit to Cortex for enrichment if available."
    ),
}

_SOURCE_LABELS: dict[str, str] = {
    "wazuh": "Wazuh (live)",
    "opensearch": "OpenSearch SIEM",
    "atomic_red_team": "Atomic Red Team (live sim)",
    "synthetic": "Synthetic",
    "synthetic (forced)": "Synthetic (forced)",
    "synthetic (fallback)": "Synthetic (fallback)",
}

# LangGraph stages shown on the live pipeline track (order matters)
_PIPELINE_NODES: list[tuple[str, str, str]] = [
    ("run_rule_engine", "Rules", "#8b5cf6"),
    ("endpoint_node", "Endpoint", "#3b82f6"),
    ("network_node", "Network", "#a78bfa"),
    ("identity_node", "Identity", "#06b6d4"),
    ("intel_node", "Intel", "#f59e0b"),
    ("verdict_node", "Verdict", "#22c55e"),
    ("iris", "IRIS", "#f97316"),
]

# Map coordinator stage IDs to pipeline track nodes
_STAGE_ALIASES: dict[str, str] = {
    "pull_alerts": "run_rule_engine",
    "prepare": "run_rule_engine",
    "debate_check": "identity_node",
    "debate_node": "identity_node",
    "metrics": "iris",
    "done": "iris",
}


@st.cache_resource(show_spinner="Initialising hunt engine (first load ~15s)…")
def _get_coordinator():
    from agents.coordinator import HuntCoordinator
    return HuntCoordinator()


def _ollama_ready() -> tuple[bool, str]:
    """Quick pre-flight: Ollama must be listening before agents run."""
    from llm.llm_client import llm_client

    if llm_client.is_available():
        return True, "Ollama connected"
    return False, (
        "Ollama is not running at http://localhost:11434. "
        "Start the Ollama app (or run `ollama serve` in a terminal), then retry."
    )

def _aggregate_iocs(findings) -> list[dict]:
    """Deduplicate IOCs across agents, keep highest confidence per value+type."""
    best: dict[tuple[str, str], dict] = {}
    agent_actions: dict[str, str] = {}

    for finding in findings:
        agent_actions[finding.agent_name] = finding.recommended_action
        for ioc in finding.iocs:
            key = (ioc.type.lower().strip(), ioc.value.strip().lower())
            row = {
                "value": ioc.value.strip(),
                "type": ioc.type.lower().strip(),
                "confidence": float(ioc.confidence),
                "source": ioc.source,
                "agent": finding.agent_name,
                "agent_action": finding.recommended_action,
                "next_step": _IOC_NEXT_STEPS.get(
                    ioc.type.lower().strip(),
                    "Investigate this indicator manually and record disposition in DFIR-IRIS.",
                ),
            }
            existing = best.get(key)
            if existing is None or row["confidence"] > existing["confidence"]:
                best[key] = row

    return sorted(best.values(), key=lambda r: r["confidence"], reverse=True)


def _render_pipeline_panel(
    stages_done: list[str],
    current_stage: str | None,
    log_lines: list[str],
    progress_pct: float = 0,
    running: bool = False,
) -> None:
    """Visual LangGraph pipeline + scrolling log (persists after hunt completes)."""
    done_set = set(stages_done)
    badge = "running" if running else "complete"
    badge_colour = "#3b82f6" if running else "#22c55e"
    render_panel_title("Live agent pipeline", badge, badge_colour)

    nodes_html = []
    for idx, (stage_id, label, colour) in enumerate(_PIPELINE_NODES):
        if running and current_stage == stage_id:
            state = "active"
        elif stage_id in done_set:
            state = "done"
        else:
            state = "pending"
        icon = "&#10003;" if state == "done" else str(idx + 1)
        dot_style = f"border-color:{colour};" if state == "active" else ""
        D = "div"
        nodes_html.append(
            f"<{D} class='pipeline-node {state}'>"
            f"<{D} class='pipeline-dot' style='{dot_style}'>{icon}</{D}>"
            f"<{D} class='pipeline-label'>{label}</{D}>"
            f"</{D}>"
        )
        if idx < len(_PIPELINE_NODES) - 1:
            next_id = _PIPELINE_NODES[idx + 1][0]
            conn_done = stage_id in done_set and next_id in done_set
            nodes_html.append(
                f"<{D} class='pipeline-connector{' done' if conn_done else ''}'></{D}>"
            )

    st.markdown(
        f"<div class='pipeline-panel'>"
        f"<div class='pipeline-track'>{''.join(nodes_html)}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    if running or progress_pct > 0:
        st.progress(
            min(max(int(progress_pct * 100), 1 if running else 0), 100),
            text=f"{'Running' if running else 'Complete'} — {int(progress_pct * 100)}%",
        )

    if log_lines:
        log_body = "<br>".join(log_lines[-14:])
        st.markdown(f"<div class='pipeline-log'>{log_body}</div>", unsafe_allow_html=True)
    elif running:
        st.markdown(
            "<div class='pipeline-log'>Initialising agents…</div>",
            unsafe_allow_html=True,
        )


def _render_input_preview(alerts, source: str, hypothesis: str) -> None:
    """Left-panel: what is being passed into the hunter."""
    st.markdown("#### Pipeline Input")
    src = _SOURCE_LABELS.get(source, source or "unknown")
    st.caption(f"Source: **{src}** · {len(alerts)} alert(s) after Sigma/YARA tagging")

    if hypothesis.strip():
        st.markdown(
            f"<div style='background:#0f172a;border:1px solid #1e2a45;border-left:3px solid #3b82f6;"
            f"border-radius:4px;padding:10px 12px;margin-bottom:12px;font-size:0.82rem;color:#94a3b8'>"
            f"<span style='color:#64748b;font-size:0.7rem;text-transform:uppercase;"
            f"letter-spacing:0.08em'>Hypothesis injected into agents</span><br>"
            f"<span style='color:#e2e8f0'>{hypothesis.strip()}</span></div>",
            unsafe_allow_html=True,
        )
    else:
        st.caption("No hypothesis — agents reason from alerts only.")

    rows = []
    for a in alerts:
        tags = ", ".join(a.tags) if a.tags else "—"
        rows.append({
            "ID": a.id[:8],
            "Severity": a.severity,
            "Source": a.source,
            "Tags": tags,
            "Summary": a.summary[:120],
        })

    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True, height=min(340, 48 + 35 * len(rows)))
        with st.expander("Raw alert payloads (audit)", expanded=False):
            for a in alerts:
                st.markdown(f"**`{a.id[:12]}`** · {a.source} · {a.severity}")
                st.json({
                    "id": a.id,
                    "source": a.source,
                    "severity": a.severity,
                    "timestamp": str(a.timestamp),
                    "tags": a.tags,
                    "summary": a.summary,
                    "raw_log": a.raw_log,
                })
    else:
        st.warning("No alerts prepared for this hunt.")


def _render_ioc_panel(findings, hunt_verdict: str) -> None:
    """Bottom panel: actionable IOC evidence with copy + recommended next steps."""
    iocs = _aggregate_iocs(findings)

    render_panel_title("Indicators of Compromise", f"{len(iocs)} found" if iocs else "none", "#22c55e")
    st.caption(
        "Copy values into your tools. Next steps are advisory — nothing is auto-remediated."
    )

    if not iocs:
        st.info("No IOCs were extracted by the agents for this hunt.")
        return

    type_colours = {"ip": "#3b82f6", "domain": "#a78bfa", "hash": "#f59e0b"}
    chips = []
    for ioc in iocs[:12]:
        tc = type_colours.get(ioc["type"], "#94a3b8")
        chips.append(
            f"<span class='ioc-chip'>"
            f"<span class='ioc-chip-type' style='background:{tc}22;color:{tc}'>"
            f"{ioc['type']}</span>"
            f"<span class='ioc-chip-value'>{ioc['value']}</span>"
            f"<span style='color:#475569;font-size:0.7rem'>{int(ioc['confidence']*100)}%</span>"
            f"</span>"
        )
    st.markdown(f"<div class='ioc-chip-row'>{''.join(chips)}</div>", unsafe_allow_html=True)

    # Top recommended action from highest-confidence finding that has IOCs
    top = max(
        (f for f in findings if f.iocs),
        key=lambda f: f.confidence,
        default=None,
    )
    if top:
        st.markdown(
            f"<div style='background:#0f172a;border:1px solid #1e2a45;border-left:3px solid #22c55e;"
            f"border-radius:4px;padding:10px 14px;margin-bottom:14px;font-size:0.85rem;color:#94a3b8'>"
            f"<strong style='color:#4ade80'>Hunt-level next step</strong> "
            f"<span style='color:#64748b'>({top.agent_name} · {int(top.confidence*100)}%)</span><br>"
            f"{top.recommended_action}</div>",
            unsafe_allow_html=True,
        )

    # Compact table overview
    st.dataframe(
        [
            {
                "Value": i["value"],
                "Type": i["type"],
                "Confidence": f"{int(round(i['confidence'] * 100))}%",
                "Agent": i["agent"],
                "IOC source": i["source"],
            }
            for i in iocs
        ],
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("##### Investigate / copy each indicator")
    for idx, ioc in enumerate(iocs):
        type_colour = {"ip": "#3b82f6", "domain": "#a78bfa", "hash": "#f59e0b"}.get(
            ioc["type"], "#94a3b8"
        )
        with st.expander(
            f"{ioc['type'].upper()}  ·  {ioc['value'][:72]}"
            f"{'…' if len(ioc['value']) > 72 else ''}"
            f"  ·  {int(ioc['confidence'] * 100)}%",
            expanded=(idx < 3 and hunt_verdict != "benign"),
        ):
            c1, c2 = st.columns([2, 1])
            with c1:
                st.markdown(
                    f"<span style='font-size:0.7rem;color:#64748b;text-transform:uppercase;"
                    f"letter-spacing:0.08em'>Value — click copy on the code block</span>",
                    unsafe_allow_html=True,
                )
                st.code(ioc["value"], language=None)
            with c2:
                st.markdown(
                    f"<div style='padding-top:18px'>"
                    f"<span style='display:inline-block;padding:2px 8px;border-radius:4px;"
                    f"background:{type_colour}22;color:{type_colour};font-size:0.75rem;"
                    f"font-weight:600;border:1px solid {type_colour}44'>{ioc['type']}</span>"
                    f"<div style='margin-top:8px;font-size:0.75rem;color:#64748b'>"
                    f"Found by <strong style='color:#94a3b8'>{ioc['agent']}</strong><br>"
                    f"Confidence <strong style='color:#94a3b8'>"
                    f"{int(round(ioc['confidence'] * 100))}%</strong>"
                    f"</div></div>",
                    unsafe_allow_html=True,
                )

            st.markdown(
                f"<div style='background:#0f172a;border:1px solid #1e2a45;border-left:3px solid {type_colour};"
                f"border-radius:4px;padding:10px 12px;font-size:0.82rem;color:#94a3b8'>"
                f"<strong style='color:#e2e8f0'>Recommended next step</strong><br>"
                f"{ioc['next_step']}<br><br>"
                f"<span style='color:#64748b'>Agent suggested:</span> {ioc['agent_action']}"
                f"</div>",
                unsafe_allow_html=True,
            )


def _render_verdict(result, elapsed: float) -> None:
    VERDICT_COLOUR = {
        "malicious": "#ef4444",
        "suspicious": "#f59e0b",
        "benign": "#22c55e",
    }
    VERDICT_BG = {
        "malicious": "#1f0a0a",
        "suspicious": "#1f150a",
        "benign": "#0a1f0f",
    }
    vc = VERDICT_COLOUR.get(result.verdict, "#94a3b8")
    vb = VERDICT_BG.get(result.verdict, "#111827")

    st.markdown(
        f"<div style='background:{vb};border:1px solid {vc}33;border-left:4px solid {vc};"
        f"border-radius:8px;padding:16px 20px;margin-bottom:14px;display:flex;"
        f"align-items:center;gap:20px'>"
        f"<div>"
        f"<div style='font-size:0.7rem;text-transform:uppercase;letter-spacing:0.1em;color:#475569'>Verdict</div>"
        f"<div style='font-size:1.75rem;font-weight:800;color:{vc};letter-spacing:-0.02em'>"
        f"{result.verdict.upper()}</div>"
        f"</div>"
        f"<div style='flex:1'>"
        f"<div style='background:#0a0f1e;border:1px solid #1e2a45;border-radius:4px;height:10px;overflow:hidden'>"
        f"<div style='background:{vc};width:{int(result.score*100)}%;height:100%'></div>"
        f"</div>"
        f"<div style='font-size:0.75rem;color:#475569;margin-top:4px'>"
        f"Confidence: {int(round(result.score * 100))}%</div>"
        f"</div>"
        f"<div style='text-align:right'>"
        f"<div style='font-size:0.7rem;color:#475569'>Duration</div>"
        f"<div style='font-weight:600;color:#94a3b8'>{elapsed:.0f}s</div>"
        f"</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    if result.mitre_techniques:
        badges = "".join(
            f"<span class='technique-badge'>{t}</span>" for t in result.mitre_techniques
        )
        st.markdown(
            f"<div style='margin-bottom:12px'>"
            f"<span style='font-size:0.7rem;color:#475569;text-transform:uppercase;"
            f"letter-spacing:0.08em;margin-right:8px'>MITRE ATT&CK</span>{badges}"
            f"</div>",
            unsafe_allow_html=True,
        )


def _render_agent_findings(result) -> None:
    render_panel_title("Agent Findings", f"{len(result.findings)} agents", "#3b82f6")
    AGENT_COLOUR = {
        "endpoint": "#3b82f6",
        "network": "#8b5cf6",
        "identity": "#06b6d4",
        "intel": "#f59e0b",
    }
    cards = []
    for finding in result.findings:
        ac = AGENT_COLOUR.get(finding.agent_name, "#64748b")
        conf_pct = int(finding.confidence * 100)
        ioc_note = f" · {len(finding.iocs)} IOC(s)" if finding.iocs else ""
        cards.append(
            f"<div class='agent-mini-card' style='border-top-color:{ac}'>"
            f"<div class='agent-mini-name'>{finding.agent_name} agent{ioc_note}</div>"
            f"<div class='agent-mini-conf' style='color:{ac}'>{conf_pct}%</div>"
            f"<div class='agent-mini-tech'>{finding.mitre_technique}</div>"
            f"<div class='agent-mini-summary'>{finding.summary}</div>"
            f"</div>"
        )
    st.markdown(f"<div class='agent-grid'>{''.join(cards)}</div>", unsafe_allow_html=True)
    with st.expander("Full agent recommendations", expanded=False):
        for finding in result.findings:
            st.markdown(f"**{finding.agent_name.title()}** — {finding.recommended_action}")



# ── Header ────────────────────────────────────────────────────────────────────
render_page_header(
    "Threat Hunt Console",
    "Review exactly what enters the pipeline — then start the agents",
)

_wf_step = (
    3 if st.session_state.get("last_result")
    else 2 if st.session_state.get("hunt_running")
    else 1 if st.session_state.get("input_ready")
    else 0
)
render_workflow_stepper(_wf_step)

st.markdown("<div class='control-panel'>", unsafe_allow_html=True)
st.markdown("<div class='panel-head'><span class='panel-title'>Hunt configuration</span></div>", unsafe_allow_html=True)
col_left, col_right = st.columns([3, 1])

with col_left:
    hypothesis = st.text_area(
        "Threat hypothesis",
        placeholder="e.g. 'Possible LSASS dump from WORKSTATION-01' — leave blank to pull live alerts",
        height=90,
        label_visibility="collapsed",
        key="hypothesis_input",
    )

with col_right:
    use_synthetic = st.checkbox(
        "Synthetic data",
        value=True,
        help="Use synthetic alerts (safe for demo)",
    )
    n_alerts = st.slider("Alerts", 3, 10, 5, label_visibility="visible")

btn_prep, btn_run, btn_clear = st.columns([2, 2, 1])
with btn_prep:
    prepare_btn = st.button(
        "1 · Prepare Input",
        use_container_width=True,
        help="Fetch alerts + run Sigma/YARA — show exactly what agents will receive. Does NOT start the AI yet.",
    )
with btn_run:
    start_btn = st.button(
        "2 · Start Agents",
        type="primary",
        use_container_width=True,
        disabled=not bool(st.session_state.get("input_ready")),
        help="Run the multi-agent hunt on the prepared input package.",
    )
with btn_clear:
    clear_btn = st.button("Clear", use_container_width=True)

st.markdown("</div>", unsafe_allow_html=True)

pipeline_placeholder = st.empty()

def _refresh_pipeline_ui(running: bool = False) -> None:
    log = st.session_state.get("pipeline_log") or []
    if not log and not running and not st.session_state.get("hunt_running"):
        pipeline_placeholder.empty()
        return
    with pipeline_placeholder.container():
        st.markdown("---")
        _render_pipeline_panel(
            stages_done=st.session_state.get("pipeline_stages_done", []),
            current_stage=st.session_state.get("pipeline_current"),
            log_lines=log,
            progress_pct=float(st.session_state.get("pipeline_progress", 0)),
            running=running or bool(st.session_state.get("hunt_running")),
        )

if not start_btn:
    _refresh_pipeline_ui(running=bool(st.session_state.get("hunt_running")))

if clear_btn:
    for k in (
        "hunt_alerts", "hunt_source", "hunt_hypothesis", "input_ready",
        "last_result", "last_elapsed", "last_hunt_id",
        "pipeline_log", "pipeline_stages_done", "pipeline_current",
        "pipeline_progress", "hunt_running",
    ):
        st.session_state.pop(k, None)
    st.rerun()

# ── Step 1: prepare input ONLY (no agents) ────────────────────────────────────
if prepare_btn:
    coordinator = _get_coordinator()
    with st.spinner("Fetching alerts and tagging with Sigma/YARA…"):
        alerts, source = coordinator.prepare_alerts(use_synthetic, n_alerts)
    st.session_state["hunt_alerts"] = alerts
    st.session_state["hunt_source"] = source
    st.session_state["hunt_hypothesis"] = (hypothesis or "").strip()
    st.session_state["input_ready"] = True
    # New input package → clear previous hunt result so UI focuses on preview
    st.session_state.pop("last_result", None)
    st.session_state.pop("last_elapsed", None)
    st.success(
        f"Input package ready — **{len(alerts)}** alert(s) from **{source}**. "
        "Review below, then click **Start Agents**."
    )
    st.rerun()

# ── Always show prepared input BEFORE agents (if available) ───────────────────
alerts = st.session_state.get("hunt_alerts")
source = st.session_state.get("hunt_source", "unknown")
hyp = st.session_state.get("hunt_hypothesis", "")
input_ready = bool(st.session_state.get("input_ready"))
result = st.session_state.get("last_result")

if alerts is not None and input_ready and result is None and not st.session_state.get("hunt_running"):
    st.markdown("---")
    st.markdown(
        "<div style='background:#0f172a;border:1px solid #3b82f644;border-left:4px solid #3b82f6;"
        "border-radius:8px;padding:12px 16px;margin-bottom:14px;font-size:0.85rem;color:#94a3b8'>"
        "<strong style='color:#60a5fa'>Review before agents run</strong> — "
        "This is the exact package that will be sent to Endpoint, Network, Identity, and Intel. "
        "Nothing has been analysed by the LLM yet."
        "</div>",
        unsafe_allow_html=True,
    )
    _render_input_preview(alerts, source, hyp)
    st.info("When you are satisfied with the input above, click **2 · Start Agents**.")

# ── Step 2: start agents on the prepared package ──────────────────────────────
if start_btn:
    if not alerts:
        st.error("No prepared input. Click **Prepare Input** first.")
        st.stop()

    ollama_ok, ollama_msg = _ollama_ready()
    if not ollama_ok:
        st.error(ollama_msg)
        st.stop()

    st.session_state["hunt_running"] = True
    st.session_state["pipeline_log"] = []
    st.session_state["pipeline_stages_done"] = []
    st.session_state["pipeline_current"] = "prepare"
    st.session_state["pipeline_progress"] = 0.02
    _steps: list[str] = []

    def _on_progress(stage: str, message: str, pct: float) -> None:
        mapped = _STAGE_ALIASES.get(stage, stage)
        stages = st.session_state.setdefault("pipeline_stages_done", [])
        if mapped not in stages:
            stages.append(mapped)
        st.session_state["pipeline_current"] = mapped
        st.session_state["pipeline_progress"] = pct
        stamp = time.strftime("%H:%M:%S")
        if _steps and not _steps[-1].startswith("✓"):
            _steps[-1] = "✓" + _steps[-1][1:]
        _steps.append(f"→ [{stamp}] {message}")
        st.session_state["pipeline_log"] = list(_steps)
        _refresh_pipeline_ui(running=True)

    coordinator = _get_coordinator()
    _on_progress("prepare", "Starting multi-agent hunt pipeline…", 0.02)
    _refresh_pipeline_ui(running=True)

    t0 = time.monotonic()
    try:
        result = coordinator.run_hunt(
            hypothesis=hyp or "",
            alerts=alerts,
            use_synthetic=use_synthetic,
            n_alerts=n_alerts,
            on_progress=_on_progress,
        )
        elapsed = time.monotonic() - t0
        st.session_state["last_result"] = result
        st.session_state["last_elapsed"] = elapsed
        st.session_state["last_hunt_id"] = result.hunt_id
        if _steps and not _steps[-1].startswith("✓"):
            _steps[-1] = "✓" + _steps[-1][1:]
        st.session_state["pipeline_log"] = list(_steps)
        st.session_state["pipeline_progress"] = 1.0
        st.session_state["pipeline_current"] = None
        for sid, _, _ in _PIPELINE_NODES:
            if sid not in st.session_state["pipeline_stages_done"]:
                st.session_state["pipeline_stages_done"].append(sid)
    except Exception as exc:
        st.session_state["hunt_running"] = False
        st.error(f"Hunt failed: {exc}")
        st.stop()
    st.session_state["hunt_running"] = False
    st.rerun()

# ── Results after agents finish ───────────────────────────────────────────────
result = st.session_state.get("last_result")
alerts = st.session_state.get("hunt_alerts")
source = st.session_state.get("hunt_source", "unknown")
hyp = st.session_state.get("hunt_hypothesis", "")
elapsed = float(st.session_state.get("last_elapsed", 0))

if result is not None and alerts is not None:
    st.markdown("---")
    _render_verdict(result, elapsed)

    if result.verdict in ("malicious", "suspicious"):
        from shared.config import iris_url as _iris_url
        iris_url = _iris_url().rstrip("/")
        vc2 = "#ef4444" if result.verdict == "malicious" else "#f59e0b"
        label = "MALICIOUS VERDICT" if result.verdict == "malicious" else "SUSPICIOUS VERDICT"
        if getattr(result, "case_id", None):
            case_msg = (
                f"Investigation case <strong>#{result.case_id}</strong> created in DFIR-IRIS. "
                f"<a href='{iris_url}' target='_blank' "
                f"style='color:#3b82f6;text-decoration:none'>Open IRIS →</a>"
            )
        else:
            case_msg = (
                "Verdict requires investigation — IRIS case was not created "
                "(check IRIS_URL / IRIS_API_KEY in .env, then restart Streamlit)."
            )
        st.markdown(
            f"<div style='margin-bottom:16px;background:#0f172a;border:1px solid {vc2}33;"
            f"border-left:3px solid {vc2};border-radius:6px;padding:12px 16px;"
            f"font-size:0.85rem;color:#94a3b8'>"
            f"<strong style='color:{vc2}'>{label}</strong> — {case_msg}"
            f"</div>",
            unsafe_allow_html=True,
        )

    left, right = st.columns([2, 3], gap="large")
    with left:
        st.markdown("<div class='results-section'>", unsafe_allow_html=True)
        _render_input_preview(alerts, source, hyp)
        st.markdown("</div>", unsafe_allow_html=True)
    with right:
        st.markdown("<div class='results-section'>", unsafe_allow_html=True)
        _render_agent_findings(result)
        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("<div class='results-section' style='margin-top:14px'>", unsafe_allow_html=True)
    _render_ioc_panel(result.findings, result.verdict)
    st.markdown("</div>", unsafe_allow_html=True)

elif not input_ready:
    st.info(
        "**Step 1:** click **Prepare Input** to load and tag alerts — you will see the exact "
        "package before any AI runs. **Step 2:** click **Start Agents** when ready."
    )
