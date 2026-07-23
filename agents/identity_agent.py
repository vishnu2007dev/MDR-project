"""
agents/identity_agent.py — Identity and Access Management Analyst agent.

This agent specialises in identity-based threat detection:
  - Password spraying (many failed logins across many accounts)
  - Pass-the-hash / Pass-the-Ticket attacks
  - Kerberoasting (requesting service tickets to crack offline)
  - Account creation/modification (attacker persistence via new accounts)
  - Privilege escalation (user added to admin group)
  - Azure AD / Entra ID abuse (OAuth token theft, consent grants)
  - Impossible travel (login from two geographically distant locations)

Identity logs come from:
  - Windows Event Log (Event IDs 4624, 4625, 4648, 4672, 4728)
  - Wazuh (normalises Windows security events)
  - EntraGoat / Azure AD audit logs (IDENTITY_LOG_PATH in .env)

Data flow:
  HuntState.alerts → build_alert_prompt() → LLMClient.chat_json()
  → AgentFinding(**result) → HuntState.identity_finding
"""

from __future__ import annotations

import json
from pathlib import Path

from agents.graph_state import HuntState
from llm.llm_client import llm_client
from llm.prompts import IDENTITY_SYSTEM_PROMPT, build_alert_prompt
from shared.config import settings
from shared.schemas import AgentFinding
from shared.logger import get_agent_logger
from shared.ioc_utils import (
    coerce_finding_fields,
    extract_iocs_from_alerts,
    merge_iocs,
    parse_llm_iocs,
)

log = get_agent_logger("identity")


def run_identity_node(state: HuntState) -> HuntState:
    """
    LangGraph node: run the Identity Analyst agent on the current hunt state.

    Also enriches the alert context with identity log data from the
    IDENTITY_LOG_PATH file (EntraGoat / Azure AD / synthetic logs).

    Args:
        state: Current HuntState with alerts populated.

    Returns:
        Updated HuntState with identity_finding set.
    """
    log.info(f"Identity agent starting — {len(state['alerts'])} alerts")

    alerts = state["alerts"][:10]

    # Attempt to enrich with identity log context
    identity_context = _load_identity_log_context()

    user_message = build_alert_prompt(alerts, hypothesis=state.get("hypothesis", ""))

    try:
        raw_result = llm_client.chat_json(
            system_prompt=IDENTITY_SYSTEM_PROMPT,
            user_message=user_message,
            # Pass identity log context as additional context for the LLM
            context=identity_context,
        )

        finding = _parse_finding(raw_result, state["alerts"][:10])
        log.info(
            f"Identity agent complete — technique={finding.mitre_technique}, "
            f"confidence={finding.confidence:.2f}"
        )
        return {**state, "identity_finding": finding}

    except Exception as exc:
        log.error(f"Identity agent failed: {exc}")
        fallback = _make_fallback_finding(
            f"Identity agent error: {exc}",
            state.get("alerts", [])[:10],
        )
        return {**state, "identity_finding": fallback, "error": str(exc)}


def _load_identity_log_context() -> str:
    """
    Load recent entries from the identity log file for additional context.

    The identity log file (settings.identity_log_path) contains structured
    events from EntraGoat, Azure AD, or synthetic identity data. We load
    the last 5 entries as text context for the LLM.

    Returns:
        Formatted string of recent identity events, or empty string if
        the file doesn't exist or can't be read.
    """
    log_path = Path(settings.identity_log_path)
    if not log_path.exists():
        return ""

    try:
        with open(log_path, encoding="utf-8") as f:
            data = json.load(f)

        # Take the last 5 events to avoid overwhelming the context window
        events = data if isinstance(data, list) else data.get("events", [])
        recent = events[-5:] if len(events) > 5 else events

        if not recent:
            return ""

        lines = ["Recent identity/authentication events:"]
        for i, event in enumerate(recent, 1):
            # Summarise each event to keep context short
            user = event.get("user", event.get("username", "unknown"))
            action = event.get("action", event.get("event_type", "unknown"))
            ip = event.get("ip", event.get("source_ip", ""))
            lines.append(f"  [{i}] user={user} action={action} ip={ip}")

        return "\n".join(lines)

    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        log.warning(f"Could not parse identity log at {log_path}: {exc}")
        return ""


def _parse_finding(raw: dict, alerts: list) -> AgentFinding:
    """Convert raw LLM dict into validated AgentFinding with defaults + real IOCs."""
    llm_iocs = parse_llm_iocs(raw.get("iocs", []))
    cleaned = coerce_finding_fields(raw, "identity")
    cleaned["mitre_technique"] = llm_client.validate_technique(
        str(cleaned.get("mitre_technique", "T0000"))
    )
    iocs = merge_iocs(llm_iocs, extract_iocs_from_alerts(alerts))
    return AgentFinding(**cleaned, iocs=iocs)


def _make_fallback_finding(reason: str, alerts: list | None = None) -> AgentFinding:
    """Fallback low-confidence finding for identity agent failures."""
    return AgentFinding(
        agent_name="identity",
        summary=f"Identity agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=extract_iocs_from_alerts(alerts or []),
    )
