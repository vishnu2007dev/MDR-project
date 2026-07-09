# sruthi and vishnu
from __future__ import annotations
from crewai import Agent, LLM
from agents.graph_state import HuntState
from intel.misp_client import misp_client
from intel.opencti_client import opencti_client
from soar.cortex_client import cortex_client
from llm.llm_client import llm_client
from llm.prompts import INTEL_SYSTEM_PROMPT, build_intel_prompt
from shared.config import settings
from shared.schemas import AgentFinding, IOC
from shared.logger import get_agent_logger
log = get_agent_logger("intel")
_ollama_llm = LLM(
    model=f"ollama/{settings.ollama_model}",
    base_url=settings.ollama_url,
    temperature=0.1,
)
intel_analyst = Agent(
    role="Senior Threat Intelligence Analyst",
    goal=(
        "Correlate IOCs extracted from endpoint, network, and identity analysis "
        "against known threat actor campaigns and malware families. "
        "Produce a consolidated intelligence assessment that identifies "
        "the threat actor or malware family if possible."
    ),
    backstory=(
        "You are a threat intelligence analyst with 12 years of experience "
        "tracking APT groups, ransomware gangs, and state-sponsored actors. "
        "You have contributed to MISP threat sharing feeds and published "
        "threat reports on FIN7, Lazarus Group, and ALPHV/BlackCat. "
        "You correlate IOCs to campaigns with precision, never attributing "
        "without sufficient evidence."
    ),
    llm=_ollama_llm,
    verbose=False,
    allow_delegation=False,
)
def run_intel_node(state: HuntState) -> HuntState:
    log.info("Intel agent starting — collecting IOCs from other agents")
    all_iocs: list[IOC] = []
    for finding_key in ("endpoint_finding", "network_finding", "identity_finding"):
        finding: AgentFinding | None = state.get(finding_key)
        if finding and finding.iocs:
            all_iocs.extend(finding.iocs)
    log.info(f"Intel agent collected {len(all_iocs)} IOCs for correlation")
    misp_context    = misp_client.enrich_iocs(all_iocs)
    opencti_context = opencti_client.enrich_iocs(all_iocs)
    cortex_context  = cortex_client.enrich_iocs(all_iocs)
    technique_ids = list({
        f.mitre_technique
        for f_key in ("endpoint_finding", "network_finding", "identity_finding")
        if (f := state.get(f_key)) and f.mitre_technique and f.mitre_technique != "T0000"
    })
    for tid in technique_ids[:3]:
        actor_context = opencti_client.get_technique_actors(tid)
        if actor_context:
            opencti_context += f"\n  {actor_context}"
    combined_context = "\n".join(filter(None, [misp_context, opencti_context, cortex_context]))
    if combined_context:
        log.info(
            f"Intel agent enrichment complete — "
            f"MISP={'yes' if misp_context else 'no'} "
            f"OpenCTI={'yes' if opencti_context else 'no'} "
            f"Cortex={'yes' if cortex_context else 'no'}"
        )
    ioc_dicts = [
        {
            "value": ioc.value,
            "type": ioc.type,
            "confidence": ioc.confidence,
            "source": ioc.source,
        }
        for ioc in all_iocs
    ]
    user_message = build_intel_prompt(
        ioc_dicts,
        hypothesis=state.get("hypothesis", ""),
    )
    try:
        raw_result = llm_client.chat_json(
            system_prompt=INTEL_SYSTEM_PROMPT,
            user_message=user_message,
            context=combined_context,
        )
        finding = _parse_finding(raw_result, all_iocs)
        log.info(
            f"Intel agent complete — technique={finding.mitre_technique}, "
            f"confidence={finding.confidence:.2f}"
        )
        return {**state, "intel_finding": finding}
    except Exception as exc:
        log.error(f"Intel agent failed: {exc}")
        fallback = _make_fallback_finding(f"Intel agent error: {exc}", all_iocs)
        return {**state, "intel_finding": fallback, "error": str(exc)}
def _normalise_ioc_type(raw_type: str) -> str:
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
    return "ip"
def _parse_finding(raw: dict, original_iocs: list[IOC]) -> AgentFinding:
    raw["agent_name"] = "intel"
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
            log.warning(f"Skipping malformed IOC from intel agent: {exc}")
    if not parsed_iocs and original_iocs:
        parsed_iocs = original_iocs
    return AgentFinding(**raw, iocs=parsed_iocs)
def _make_fallback_finding(reason: str, iocs: list[IOC]) -> AgentFinding:
    return AgentFinding(
        agent_name="intel",
        summary=f"Intel agent could not complete analysis. {reason[:200]}",
        confidence=0.1,
        mitre_technique="T0000",
        recommended_action="Retry the hunt or check Ollama availability.",
        iocs=iocs,
    )
