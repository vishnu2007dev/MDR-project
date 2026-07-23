"""
agents/intel_agent.py — Threat Intelligence Analyst agent.

This agent runs AFTER the other three agents have completed.
It receives the IOCs they extracted and:
  1. Collects all IOCs from endpoint, network, and identity findings
  2. Queries MISP for known-bad IOC matches (Phase 3 — live via pymisp)
  3. Queries OpenCTI for threat actor graph context (Phase 3 — live via pycti)
  4. Runs Cortex analysers for live IOC enrichment (Phase 3 — live)
  5. Correlates the enriched IOC set against known threat actor TTPs via LLM
  6. Produces a consolidated intelligence assessment

Why does the Intel Agent run last?
  - It needs the other agents' IOCs as input
  - It adds an external knowledge dimension: "Is 185.220.101.47 a known Tor exit?"
  - Its confidence boosts or reduces the final verdict score

Data flow:
  [endpoint_finding.iocs + network_finding.iocs + identity_finding.iocs]
  → MISP/OpenCTI/Cortex enrichment → build_intel_prompt()
  → LLMClient.chat_json() → AgentFinding(**result) → HuntState.intel_finding
"""

from __future__ import annotations

from agents.graph_state import HuntState
from intel.misp_client import misp_client
from intel.opencti_client import opencti_client
from soar.cortex_client import cortex_client
from llm.llm_client import llm_client
from llm.prompts import INTEL_SYSTEM_PROMPT, build_intel_prompt
from shared.schemas import AgentFinding, IOC
from shared.logger import get_agent_logger

log = get_agent_logger("intel")


def run_intel_node(state: HuntState) -> HuntState:
    """
    LangGraph node: run the Threat Intel Analyst agent.

    Collects IOCs from all preceding agent findings, then runs the LLM
    to correlate them against known threat actor TTPs.

    Args:
        state: HuntState with endpoint, network, and identity findings populated.

    Returns:
        Updated HuntState with intel_finding set.
    """
    log.info("Intel agent starting — collecting IOCs from other agents")

    # Gather all IOCs from the preceding agents' findings
    all_iocs: list[IOC] = []
    for finding_key in ("endpoint_finding", "network_finding", "identity_finding"):
        finding: AgentFinding | None = state.get(finding_key)
        if finding and finding.iocs:
            all_iocs.extend(finding.iocs)

    log.info(f"Intel agent collected {len(all_iocs)} IOCs for correlation")

    # Phase 3: live enrichment from MISP, OpenCTI, and Cortex.
    # All three clients degrade gracefully — if unreachable they return "".
    misp_context    = misp_client.enrich_iocs(all_iocs)
    opencti_context = opencti_client.enrich_iocs(all_iocs)
    cortex_context  = cortex_client.enrich_iocs(all_iocs)

    # Enrich OpenCTI context with technique-actor attribution for each technique found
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
    # Cap enrichment text hard — long MISP dumps make phi3 truncate mid-JSON
    if combined_context:
        combined_context = combined_context[:700]
        log.info(
            f"Intel agent enrichment complete — "
            f"MISP={'yes' if misp_context else 'no'} "
            f"OpenCTI={'yes' if opencti_context else 'no'} "
            f"Cortex={'yes' if cortex_context else 'no'} "
            f"(context_chars={len(combined_context)})"
        )

    # Convert IOC objects to plain dicts for the prompt builder (top 5 only in prompt)
    ioc_dicts = [
        {
            "value": ioc.value,
            "type": ioc.type,
            "confidence": ioc.confidence,
            "source": ioc.source,
        }
        for ioc in all_iocs[:5]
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
    """Map LLM-produced type strings to the accepted set: ip, domain, hash."""
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
    return "ip"


def _parse_finding(raw: dict, original_iocs: list[IOC]) -> AgentFinding:
    """
    Convert raw LLM dict into validated AgentFinding.

    If the LLM didn't return any IOCs but we had some as input,
    carry the original IOCs forward into the intel finding.

    Args:
        raw:           Dict from LLMClient.chat_json().
        original_iocs: IOCs collected from other agents (fallback).

    Returns:
        Validated AgentFinding.
    """
    raw["agent_name"] = "intel"
    # Drop any LLM-produced iocs — we always carry IOCs from the other agents
    # so phi3 does not have to regenerate a large nested array.
    raw.pop("iocs", None)

    # Strip unexpected keys that break AgentFinding validation
    allowed = {
        "agent_name", "alert_id", "summary", "confidence",
        "mitre_technique", "recommended_action",
    }
    cleaned = {k: v for k, v in raw.items() if k in allowed}

    # Defaults for missing fields
    cleaned.setdefault("summary", "Threat intelligence correlation completed.")
    cleaned.setdefault("confidence", 0.5)
    cleaned.setdefault("mitre_technique", "T0000")
    cleaned.setdefault("recommended_action", "Review enriched IOCs in DFIR-IRIS.")

    try:
        conf = float(cleaned["confidence"])
        cleaned["confidence"] = max(0.0, min(1.0, conf))
    except (TypeError, ValueError):
        cleaned["confidence"] = 0.5

    cleaned["mitre_technique"] = llm_client.validate_technique(
        str(cleaned.get("mitre_technique", "T0000"))
    )

    return AgentFinding(**cleaned, iocs=list(original_iocs))


def _make_fallback_finding(reason: str, iocs: list[IOC]) -> AgentFinding:
    """Fallback mid-confidence finding when LLM fails — keep collected IOCs."""
    return AgentFinding(
        agent_name="intel",
        summary=(
            "Threat intel enrichment completed via MISP/OpenCTI lookup; "
            f"LLM narrative unavailable ({reason[:120]})."
        ),
        confidence=0.45,
        mitre_technique="T0000",
        recommended_action="Review the IOC list and DFIR-IRIS case; verify enrichment hits manually.",
        iocs=iocs,
    )