# sruthi and vishnu
from __future__ import annotations
import asyncio
from typing import TYPE_CHECKING
from loguru import logger
if TYPE_CHECKING:
    from agents.graph_state import HuntState
try:
    from autogen_agentchat.agents import AssistantAgent
    from autogen_agentchat.teams import RoundRobinGroupChat
    from autogen_agentchat.conditions import MaxMessageTermination
    from autogen_ext.models.openai import OpenAIChatCompletionClient
    _AUTOGEN_AVAILABLE = True
except ImportError:
    _AUTOGEN_AVAILABLE = False
    logger.warning("autogen_agentchat not available — debate node will pass through")
from shared.config import settings
from shared.schemas import AgentFinding
_MAX_ROUNDS = 2
_SUMMARY_MAX_CHARS = 400
def run_debate_node(state: "HuntState") -> "HuntState":
    logger.info("debate_node: agents disagreed — starting AutoGen GroupChat")
    if not _AUTOGEN_AVAILABLE:
        logger.warning("debate_node: AutoGen not available — passing through")
        return {**state, "debate_triggered": True, "debate_result": ""}
    endpoint_f = state.get("endpoint_finding")
    network_f  = state.get("network_finding")
    identity_f = state.get("identity_finding")
    findings = [f for f in [endpoint_f, network_f, identity_f] if f]
    if len(findings) < 2:
        logger.warning("debate_node: need at least 2 findings to debate")
        return {**state, "debate_triggered": True, "debate_result": ""}
    try:
        transcript = asyncio.run(_run_debate(findings))
        verdict_summary = _extract_consensus(transcript)
        logger.info(f"debate_node: debate complete. Consensus: {verdict_summary[:120]}")
        return {**state, "debate_triggered": True, "debate_result": verdict_summary}
    except Exception as exc:
        logger.error(f"debate_node failed: {exc}")
        return {**state, "debate_triggered": True, "debate_result": ""}
async def _run_debate(findings: list[AgentFinding]) -> str:
    model_client = OpenAIChatCompletionClient(
        model=settings.ollama_model,
        base_url=f"{settings.ollama_url}/v1",
        model_capabilities={
            "vision": False,
            "function_calling": False,
            "json_output": False,
        },
        max_tokens=350,
    )
    debate_brief = _build_debate_brief(findings)
    endpoint_debater = AssistantAgent(
        name="EndpointAnalyst",
        model_client=model_client,
        system_message=(
            "You are an endpoint security analyst. "
            "Review the brief, defend or challenge the endpoint verdict with evidence. "
            "Be concise — max 3 sentences. End with: VERDICT: <benign|suspicious|malicious>"
        ),
    )
    network_debater = AssistantAgent(
        name="NetworkAnalyst",
        model_client=model_client,
        system_message=(
            "You are a network security analyst. "
            "Review the brief, defend or challenge the network verdict with evidence. "
            "Be concise — max 3 sentences. End with: VERDICT: <benign|suspicious|malicious>"
        ),
    )
    identity_debater = AssistantAgent(
        name="IdentityAnalyst",
        model_client=model_client,
        system_message=(
            "You are an identity security analyst. "
            "Review all arguments so far, give the final consensus verdict. "
            "Be concise — max 3 sentences. End with: VERDICT: <benign|suspicious|malicious>"
        ),
    )
    termination = MaxMessageTermination(max_messages=_MAX_ROUNDS * 3)
    team = RoundRobinGroupChat(
        participants=[endpoint_debater, network_debater, identity_debater],
        termination_condition=termination,
    )
    result = await team.run(task=debate_brief)
    transcript_lines = []
    for msg in result.messages:
        source = getattr(msg, "source", "unknown")
        content = getattr(msg, "content", str(msg))
        transcript_lines.append(f"{source}: {str(content)[:_SUMMARY_MAX_CHARS]}")
    return "\n".join(transcript_lines)
def _build_debate_brief(findings: list[AgentFinding]) -> str:
    lines = [
        "SECURITY INCIDENT DEBATE — Agents have disagreed. Review and reach consensus.",
        "",
    ]
    for f in findings:
        ioc_str = ", ".join(i.value for i in (f.iocs or [])[:3])
        lines.append(
            f"[{f.agent_name}] "
            f"Confidence={f.confidence:.2f} | "
            f"Technique={f.technique} | "
            f"IOCs: {ioc_str or 'none'} | "
            f"Summary: {f.summary[:200]}"
        )
    lines.append("")
    lines.append(
        "Endpoint and network findings conflict. "
        "Each analyst: briefly defend your verdict or revise it. "
        "Final answer must be VERDICT: <benign|suspicious|malicious>."
    )
    return "\n".join(lines)
def _extract_consensus(transcript: str) -> str:
    lines = transcript.split("\n")
    last_verdict = ""
    last_agent = ""
    for line in lines:
        upper = line.upper()
        if "VERDICT:" in upper:
            last_verdict = line.strip()
            if ":" in line:
                last_agent = line.split(":")[0].strip()
    if last_verdict:
        return f"Debate consensus from {last_agent}: {last_verdict}"
    return transcript[:500]
