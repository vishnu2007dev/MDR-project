"""
agents/network_agent.py — Network Traffic Analyst agent.

This agent specialises in network-based threat detection:
  - C2 beaconing (regular-interval HTTP/HTTPS/DNS callbacks)
  - DNS tunnelling (data exfiltration hidden in DNS queries)
  - Lateral movement over SMB (port 445) and RDP (port 3389)
  - Unusual port usage and protocol anomalies
  - TLS certificate anomalies (self-signed certs on unusual ports)
  - Data exfiltration patterns (large outbound transfers to external IPs)

Data flow:
  HuntState.alerts → build_alert_prompt() → LLMClient.chat_json()
  → AgentFinding(**result) → HuntState.network_finding
"""

from __future__ import annotations

from loguru import logger

from agents.graph_state import HuntState
from llm.llm_client import llm_client
from llm.prompts import NETWORK_SYSTEM_PROMPT, build_alert_prompt
from shared.schemas import AgentFinding
from shared.logger import get_agent_logger
from shared.ioc_utils import (
    coerce_finding_fields,
    extract_iocs_from_alerts,
    merge_iocs,
    parse_llm_iocs,
)

log = get_agent_logger("network")


def run_network_node(state: HuntState) -> HuntState:
    """
    LangGraph node: run the Network Analyst agent on the current hunt state.

    Args:
        state: Current HuntState with alerts populated.

    Returns:
        Updated HuntState with network_finding set.
    """
    log.info(f"Network agent starting — {len(state['alerts'])} alerts")

    alerts = state["alerts"][:10]
    user_message = build_alert_prompt(alerts, hypothesis=state.get("hypothesis", ""))

    try:
        raw_result = llm_client.chat_json(
            system_prompt=NETWORK_SYSTEM_PROMPT,
            user_message=user_message,
        )

        finding = _parse_finding(raw_result, alerts)
        log.info(
            f"Network agent complete — technique={finding.mitre_technique}, "
            f"confidence={finding.confidence:.2f}"
        )
        return {**state, "network_finding": finding}

    except Exception as exc:
        log.error(f"Network agent failed: {exc}")
        fallback = _make_fallback_finding(f"Network agent error: {exc}", alerts)
        return {**state, "network_finding": fallback, "error": str(exc)}


def _parse_finding(raw: dict, alerts: list) -> AgentFinding:
    """Convert raw LLM dict into validated AgentFinding with real IOCs only."""
    llm_iocs = parse_llm_iocs(raw.get("iocs", []))
    cleaned = coerce_finding_fields(raw, "network")
    cleaned["mitre_technique"] = llm_client.validate_technique(
        str(cleaned.get("mitre_technique", "T0000"))
    )
    iocs = merge_iocs(llm_iocs, extract_iocs_from_alerts(alerts))
    return AgentFinding(**cleaned, iocs=iocs)


def _make_fallback_finding(reason: str, alerts: list | None = None) -> AgentFinding:
    """Fallback low-confidence finding for network agent failures."""
    return AgentFinding(
        agent_name="network",
        summary=f"Network agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=extract_iocs_from_alerts(alerts or []),
    )
