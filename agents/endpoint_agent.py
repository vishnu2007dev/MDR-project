"""
agents/endpoint_agent.py — Endpoint Security Analyst agent.

This agent specialises in host-based threat analysis:
  - Process injection and hollowing
  - Credential dumping (LSASS, SAM, NTDS)
  - Persistence via registry, scheduled tasks, services
  - Living-off-the-land binaries (LOLBins: certutil, regsvr32, mshta)
  - Lateral movement artefacts on the host side (PsExec service install)

Architecture:
  - System prompt (llm/prompts.py): defines agent identity and output schema
  - LLMClient: performs the actual Ollama call (never call Ollama directly)
  - This module exports run_endpoint_node() for LangGraph to call

Data flow:
  HuntState.alerts → build_alert_prompt() → LLMClient.chat_json()
  → AgentFinding(**result) → HuntState.endpoint_finding
"""

from __future__ import annotations

from loguru import logger

from agents.graph_state import HuntState
from llm.llm_client import llm_client
from llm.prompts import ENDPOINT_SYSTEM_PROMPT, build_alert_prompt
from shared.schemas import AgentFinding
from shared.logger import get_agent_logger
from shared.ioc_utils import (
    coerce_finding_fields,
    extract_iocs_from_alerts,
    merge_iocs,
    parse_llm_iocs,
)

log = get_agent_logger("endpoint")


def run_endpoint_node(state: HuntState) -> HuntState:
    """
    LangGraph node: run the Endpoint Analyst agent on the current hunt state.

    This is the function LangGraph calls. It takes the full HuntState,
    runs the endpoint agent, and returns an updated HuntState with
    endpoint_finding populated.

    Args:
        state: Current HuntState (must have alerts populated).

    Returns:
        Updated HuntState with endpoint_finding set.
        On error, sets state["error"] and returns a low-confidence finding.
    """
    log.info(f"Endpoint agent starting — {len(state['alerts'])} alerts")

    # Chunk alerts to max 10 (as per .cursorrules)
    # If more than 10 alerts exist, use the first 10 (highest priority)
    alerts = state["alerts"][:10]

    user_message = build_alert_prompt(alerts, hypothesis=state.get("hypothesis", ""))

    try:
        raw_result = llm_client.chat_json(
            system_prompt=ENDPOINT_SYSTEM_PROMPT,
            user_message=user_message,
        )

        finding = _parse_finding(raw_result, alerts)
        log.info(
            f"Endpoint agent complete — technique={finding.mitre_technique}, "
            f"confidence={finding.confidence:.2f}"
        )

        # Return a new state dict with only endpoint_finding updated.
        # LangGraph merges partial state updates, so we only return
        # the fields this node is responsible for.
        return {**state, "endpoint_finding": finding}

    except Exception as exc:
        log.error(f"Endpoint agent failed: {exc}")
        # Return a fallback low-confidence finding rather than crashing the hunt.
        # The verdict engine will weight a 0.1-confidence finding very low.
        fallback = _make_fallback_finding(f"Endpoint agent error: {exc}", alerts)
        return {**state, "endpoint_finding": fallback, "error": str(exc)}


def _parse_finding(raw: dict, alerts: list) -> AgentFinding:
    """
    Convert the raw LLM response dict into a validated AgentFinding.

    Uses Pydantic validation to catch any schema violations from the LLM.
    Forces agent_name to "endpoint" regardless of what the LLM returned.
    Merges only real IOC values — rejects LLM prose placeholders.
    """
    cleaned = coerce_finding_fields(raw, "endpoint")
    cleaned["mitre_technique"] = llm_client.validate_technique(
        str(cleaned.get("mitre_technique", "T0000"))
    )
    llm_iocs = parse_llm_iocs(raw.get("iocs", []) if isinstance(raw, dict) else [])
    # raw already popped? coerce removes iocs — parse from original
    extracted = extract_iocs_from_alerts(alerts)
    iocs = merge_iocs(llm_iocs, extracted)
    return AgentFinding(**cleaned, iocs=iocs)


def _make_fallback_finding(reason: str, alerts: list | None = None) -> AgentFinding:
    """
    Create a safe, low-confidence fallback finding when the agent fails.
    Still attach any IPs/domains we can extract from the alerts.
    """
    iocs = extract_iocs_from_alerts(alerts or [])
    return AgentFinding(
        agent_name="endpoint",
        summary=f"Endpoint agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=iocs,
    )
