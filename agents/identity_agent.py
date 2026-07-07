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

from crewai import Agent, LLM

from agents.graph_state import HuntState
from llm.llm_client import llm_client
from llm.prompts import IDENTITY_SYSTEM_PROMPT, build_alert_prompt
from shared.config import settings
from shared.schemas import AgentFinding, Alert, IOC
from shared.logger import get_agent_logger

log = get_agent_logger("identity")

_ollama_llm = LLM(
    model=f"ollama/{settings.ollama_model}",
    base_url=settings.ollama_url,
    temperature=0.1,
)

identity_analyst = Agent(
    role="Senior Identity and Access Security Analyst",
    goal=(
        "Analyse authentication and access control alerts to identify account "
        "compromise, privilege escalation, and identity-based lateral movement. "
        "Produce a concise finding with MITRE technique ID and account/IP IOCs."
    ),
    backstory=(
        "You are an expert in Active Directory security, Azure AD, and IAM. "
        "You have responded to dozens of BEC incidents and APT campaigns that "
        "pivoted through compromised service accounts. You understand Kerberos "
        "deeply and can spot Golden/Silver Ticket attacks from audit logs alone."
    ),
    llm=_ollama_llm,
    verbose=False,
    allow_delegation=False,
)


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

        finding = _parse_finding(raw_result)
        log.info(
            f"Identity agent complete — technique={finding.mitre_technique}, "
            f"confidence={finding.confidence:.2f}"
        )
        return {**state, "identity_finding": finding}

    except Exception as exc:
        log.error(f"Identity agent failed: {exc}")
        fallback = _make_fallback_finding(f"Identity agent error: {exc}")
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


def _parse_finding(raw: dict) -> AgentFinding:
    """Convert raw LLM dict into validated AgentFinding, forcing agent_name."""
    raw["agent_name"] = "identity"
    raw_iocs = raw.pop("iocs", [])
    parsed_iocs: list[IOC] = []
    for raw_ioc in raw_iocs:
        try:
            raw_ioc.setdefault("source", "agent")
            raw_ioc.setdefault("confidence", 0.5)
            raw_ioc["type"] = _normalise_ioc_type(raw_ioc.get("type", "ip"))
            value = str(raw_ioc.get("value", "")).strip()
            if not value or value.startswith("[") or len(value) < 3:
                continue
            raw_ioc["value"] = value
            parsed_iocs.append(IOC(**raw_ioc))
        except Exception as exc:
            log.warning(f"Skipping malformed IOC {raw_ioc}: {exc}")
    return AgentFinding(**raw, iocs=parsed_iocs)


def _normalise_ioc_type(raw_type: str) -> str:
    """Map LLM-produced type strings to the accepted set: ip, domain, hash."""
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
    return "ip"


def _make_fallback_finding(reason: str) -> AgentFinding:
    """Fallback low-confidence finding for identity agent failures."""
    return AgentFinding(
        agent_name="identity",
        summary=f"Identity agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=[],
    )
