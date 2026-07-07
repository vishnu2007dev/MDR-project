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

from crewai import Agent, LLM
from loguru import logger

from agents.graph_state import HuntState
from llm.llm_client import llm_client
from llm.prompts import NETWORK_SYSTEM_PROMPT, build_alert_prompt
from shared.config import settings
from shared.schemas import AgentFinding, IOC
from shared.logger import get_agent_logger

log = get_agent_logger("network")

_ollama_llm = LLM(
    model=f"ollama/{settings.ollama_model}",
    base_url=settings.ollama_url,
    temperature=0.1,
)

network_analyst = Agent(
    role="Senior Network Security Analyst",
    goal=(
        "Analyse network traffic alerts to identify C2 beaconing, lateral movement, "
        "and data exfiltration. Produce a concise finding with MITRE technique ID "
        "and specific network IOCs (IPs and domains)."
    ),
    backstory=(
        "You are an expert in network forensics with deep knowledge of TCP/IP, "
        "DNS, TLS, and HTTP protocol internals. You have detected advanced persistent "
        "threats by spotting 3-second beacon intervals and base64-encoded DNS queries. "
        "You know exactly what CobaltStrike, Sliver, and Metasploit C2 traffic looks like."
    ),
    llm=_ollama_llm,
    verbose=False,
    allow_delegation=False,
)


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

        finding = _parse_finding(raw_result)
        log.info(
            f"Network agent complete — technique={finding.mitre_technique}, "
            f"confidence={finding.confidence:.2f}"
        )
        return {**state, "network_finding": finding}

    except Exception as exc:
        log.error(f"Network agent failed: {exc}")
        fallback = _make_fallback_finding(f"Network agent error: {exc}")
        return {**state, "network_finding": fallback, "error": str(exc)}


def _parse_finding(raw: dict) -> AgentFinding:
    """Convert raw LLM dict into validated AgentFinding, forcing agent_name."""
    raw["agent_name"] = "network"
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
    """Fallback low-confidence finding for network agent failures."""
    return AgentFinding(
        agent_name="network",
        summary=f"Network agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=[],
    )
