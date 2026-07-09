# sruthi and vishnu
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
    log.info(f"Identity agent starting — {len(state['alerts'])} alerts")
    alerts = state["alerts"][:10]
    identity_context = _load_identity_log_context()
    user_message = build_alert_prompt(alerts, hypothesis=state.get("hypothesis", ""))
    try:
        raw_result = llm_client.chat_json(
            system_prompt=IDENTITY_SYSTEM_PROMPT,
            user_message=user_message,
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
    log_path = Path(settings.identity_log_path)
    if not log_path.exists():
        return ""
    try:
        with open(log_path, encoding="utf-8") as f:
            data = json.load(f)
        events = data if isinstance(data, list) else data.get("events", [])
        recent = events[-5:] if len(events) > 5 else events
        if not recent:
            return ""
        lines = ["Recent identity/authentication events:"]
        for i, event in enumerate(recent, 1):
            user = event.get("user", event.get("username", "unknown"))
            action = event.get("action", event.get("event_type", "unknown"))
            ip = event.get("ip", event.get("source_ip", ""))
            lines.append(f"  [{i}] user={user} action={action} ip={ip}")
        return "\n".join(lines)
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        log.warning(f"Could not parse identity log at {log_path}: {exc}")
        return ""
def _parse_finding(raw: dict) -> AgentFinding:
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
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
    return "ip"
def _make_fallback_finding(reason: str) -> AgentFinding:
    return AgentFinding(
        agent_name="identity",
        summary=f"Identity agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=[],
    )
