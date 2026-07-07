"""
agents/endpoint_agent.py — Endpoint Security Analyst agent.

This agent specialises in host-based threat analysis:
  - Process injection and hollowing
  - Credential dumping (LSASS, SAM, NTDS)
  - Persistence via registry, scheduled tasks, services
  - Living-off-the-land binaries (LOLBins: certutil, regsvr32, mshta)
  - Lateral movement artefacts on the host side (PsExec service install)

Architecture:
  - CrewAI Agent: defines the identity (who this agent is)
  - LLMClient: does the actual LLM call (as per rules: never call Ollama directly)
  - This module exports run_endpoint_node() for LangGraph to call

Data flow:
  HuntState.alerts → build_alert_prompt() → LLMClient.chat_json()
  → AgentFinding(**result) → HuntState.endpoint_finding
"""

from __future__ import annotations

from crewai import Agent, Task, Crew, LLM

from loguru import logger

from agents.graph_state import HuntState
from llm.llm_client import llm_client
from llm.prompts import ENDPOINT_SYSTEM_PROMPT, build_alert_prompt
from shared.config import settings
from shared.schemas import AgentFinding, IOC
from shared.logger import get_agent_logger

log = get_agent_logger("endpoint")

# ── CrewAI LLM configuration ──────────────────────────────────────────────────
# CrewAI's LLM object wraps any LangChain-compatible LLM.
# We configure it to use Ollama in LiteLLM format: "ollama/<model_name>"
# This tells CrewAI where to route its own internal tool-calling (if any).
# The actual structured output extraction is done by our LLMClient, not CrewAI.
_ollama_llm = LLM(
    model=f"ollama/{settings.ollama_model}",
    base_url=settings.ollama_url,
    temperature=0.1,
)

# ── CrewAI Agent Definition ───────────────────────────────────────────────────
# The agent's role, goal, and backstory are injected into the prompt context.
# We do NOT use CrewAI's built-in task execution for structured output because
# it can produce inconsistent JSON — instead, we use our own LLMClient.
endpoint_analyst = Agent(
    role="Senior Endpoint Security Analyst",
    goal=(
        "Analyse endpoint security alerts to identify credential theft, "
        "persistence mechanisms, and lateral movement artefacts. "
        "Produce a concise, actionable finding with a MITRE ATT&CK technique ID."
    ),
    backstory=(
        "You have 10 years of experience analysing Windows and Linux endpoint "
        "telemetry. You have hunted Mimikatz, PsExec, and LOLBin abuse across "
        "thousands of enterprise environments. You prioritise accuracy over speed "
        "and never guess technique IDs you are not certain about."
    ),
    llm=_ollama_llm,
    verbose=False,       # set True to see CrewAI's internal reasoning in console
    allow_delegation=False,  # this agent works alone — no sub-delegation
)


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

        finding = _parse_finding(raw_result)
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
        fallback = _make_fallback_finding(f"Endpoint agent error: {exc}")
        return {**state, "endpoint_finding": fallback, "error": str(exc)}


def _parse_finding(raw: dict) -> AgentFinding:
    """
    Convert the raw LLM response dict into a validated AgentFinding.

    Uses Pydantic validation to catch any schema violations from the LLM.
    Forces agent_name to "endpoint" regardless of what the LLM returned.

    Args:
        raw: Dict returned by LLMClient.chat_json().

    Returns:
        Validated AgentFinding.

    Raises:
        ValueError: If required fields are missing or invalid.
    """
    # Force agent_name — the LLM could hallucinate a different name
    raw["agent_name"] = "endpoint"

    # Parse nested IOC dicts into IOC objects
    raw_iocs = raw.pop("iocs", [])
    parsed_iocs = _parse_iocs(raw_iocs)

    return AgentFinding(**raw, iocs=parsed_iocs)


def _parse_iocs(raw_iocs: list[dict]) -> list[IOC]:
    """
    Convert a list of raw IOC dicts into validated IOC objects.

    The LLM sometimes omits the 'source' field — we default it to 'agent'
    since this IOC was extracted by an agent, not from an external feed.

    Invalid IOC entries are skipped with a warning rather than crashing.
    An agent finding is still useful even if some IOCs are malformed.

    Args:
        raw_iocs: List of IOC dicts from LLM output.

    Returns:
        List of validated IOC objects (may be shorter than input if some failed).
    """
    parsed: list[IOC] = []
    for raw_ioc in raw_iocs:
        try:
            raw_ioc.setdefault("source", "agent")
            raw_ioc.setdefault("confidence", 0.5)
            raw_ioc["type"] = _normalise_ioc_type(raw_ioc.get("type", "ip"))
            # Skip empty or placeholder values the model sometimes generates
            value = str(raw_ioc.get("value", "")).strip()
            if not value or value.startswith("[") or len(value) < 3:
                continue
            raw_ioc["value"] = value
            parsed.append(IOC(**raw_ioc))
        except Exception as exc:
            log.warning(f"Skipping malformed IOC {raw_ioc}: {exc}")
    return parsed


def _normalise_ioc_type(raw_type: str) -> str:
    """Map LLM-produced type strings to the accepted set: ip, domain, hash."""
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
    return "ip"  # safe default


def _make_fallback_finding(reason: str) -> AgentFinding:
    """
    Create a safe, low-confidence fallback finding when the agent fails.

    This prevents the entire hunt from failing just because one agent had
    a transient error (e.g. Ollama was busy). The verdict engine will
    assign minimal weight to a 0.1-confidence finding.

    Args:
        reason: Description of why the fallback was triggered.

    Returns:
        AgentFinding with confidence=0.1 and T0000 technique.
    """
    return AgentFinding(
        agent_name="endpoint",
        summary=f"Endpoint agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=[],
    )
