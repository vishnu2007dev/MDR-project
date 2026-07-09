# sruthi and vishnu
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
_ollama_llm = LLM(
    model=f"ollama/{settings.ollama_model}",
    base_url=settings.ollama_url,
    temperature=0.1,
)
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
)
def run_endpoint_node(state: HuntState) -> HuntState:
    log.info(f"Endpoint agent starting — {len(state['alerts'])} alerts")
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
        return {**state, "endpoint_finding": finding}
    except Exception as exc:
        log.error(f"Endpoint agent failed: {exc}")
        fallback = _make_fallback_finding(f"Endpoint agent error: {exc}")
        return {**state, "endpoint_finding": fallback, "error": str(exc)}
def _parse_finding(raw: dict) -> AgentFinding:
    raw["agent_name"] = "endpoint"
    raw_iocs = raw.pop("iocs", [])
    parsed_iocs = _parse_iocs(raw_iocs)
    return AgentFinding(**raw, iocs=parsed_iocs)
def _parse_iocs(raw_iocs: list[dict]) -> list[IOC]:
    parsed: list[IOC] = []
    for raw_ioc in raw_iocs:
        try:
            raw_ioc.setdefault("source", "agent")
            raw_ioc.setdefault("confidence", 0.5)
            raw_ioc["type"] = _normalise_ioc_type(raw_ioc.get("type", "ip"))
            value = str(raw_ioc.get("value", "")).strip()
            if not value or value.startswith("[") or len(value) < 3:
                continue
            raw_ioc["value"] = value
            parsed.append(IOC(**raw_ioc))
        except Exception as exc:
            log.warning(f"Skipping malformed IOC {raw_ioc}: {exc}")
    return parsed
def _normalise_ioc_type(raw_type: str) -> str:
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
def _make_fallback_finding(reason: str) -> AgentFinding:
    return AgentFinding(
        agent_name="endpoint",
        summary=f"Endpoint agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or investigate Ollama availability.",
        iocs=[],
    )
