"""
agents/debate_node.py — AutoGen multi-agent debate for ambiguous hunts.

When agents disagree significantly (confidence spread > 0.3), this node
runs an AutoGen RoundRobinGroupChat so the agents can challenge each
other's reasoning and reach a more accurate consensus.

Why debate?
  - A single LLM agent can be confidently wrong
  - When endpoint says 0.9 malicious but identity says 0.3, something is off
  - Making agents argue forces them to surface contradictions
  - The resulting consensus is significantly more reliable than averaging

How AutoGen works (v0.7.x):
  - AssistantAgent wraps an LLM model client (we use Ollama via OpenAI-compat)
  - RoundRobinGroupChat manages turn order (each agent speaks once per round)
  - MaxMessageTermination stops after N total messages
  - asyncio.run() drives the async team.run() call

Architecture note:
  - The agents in the debate are *different* from the CrewAI agents above
  - They have no memory of Phase 2 findings — they reason fresh from the
    formatted summary we give them as the initial task
  - This is intentional: we want independent re-evaluation, not confirmation
  - The debate's verdict can OVERRIDE the coordinator's initial confidence scores

LLM configuration:
  - AutoGen needs an OpenAI-compatible API endpoint
  - Ollama provides this at /v1 with model name phi3:latest
  - We set max_tokens=350 for the same token-cap reason as the main agents
"""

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


# ── Debate configuration ───────────────────────────────────────────────────────

# Maximum debate rounds. Each round = all agents speak once.
# 2 rounds = each agent speaks twice → 6 total messages for 3 agents.
_MAX_ROUNDS = 2

# Characters each agent's summary message is capped at to control context size
_SUMMARY_MAX_CHARS = 400


def run_debate_node(state: "HuntState") -> "HuntState":
    """
    LangGraph node: run AutoGen debate if agents disagreed.

    This function is the LangGraph node callable. It's invoked when
    coordinator's _should_debate() routing returns 'debate'.

    It:
      1. Formats each agent's finding into a debate brief
      2. Runs a 2-round AutoGen GroupChat with endpoint/network/identity perspectives
      3. Parses the chat transcript to extract a consensus verdict
      4. Updates the state's debate_result field with the outcome

    Args:
        state: Current HuntState with endpoint, network, identity findings.

    Returns:
        Updated HuntState with debate_result populated and
        debate_triggered=True set for metrics.
    """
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


# ── Async debate implementation ────────────────────────────────────────────────

async def _run_debate(findings: list[AgentFinding]) -> str:
    """
    Create AutoGen agents and run the GroupChat debate.

    Args:
        findings: List of AgentFinding objects from the three specialist agents.

    Returns:
        The full transcript of the debate as a single string.
    """
    # AutoGen needs an OpenAI-compatible client.
    # Ollama serves this at: http://localhost:11434/v1
    # We use a dummy api_key since Ollama doesn't require authentication.
    model_client = OpenAIChatCompletionClient(
        model=settings.ollama_model,
        base_url=f"{settings.ollama_url}/v1",
        api_key="ollama",                    # Ollama ignores the key
        model_capabilities={
            "vision": False,
            "function_calling": False,
            "json_output": False,
        },
        max_tokens=350,
    )

    # Build the initial debate brief — what all agents read before speaking
    debate_brief = _build_debate_brief(findings)

    # Create one AutoGen agent per domain perspective.
    # system_message defines their analytical lens.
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

    # RoundRobinGroupChat cycles through agents in order for N rounds
    termination = MaxMessageTermination(max_messages=_MAX_ROUNDS * 3)
    team = RoundRobinGroupChat(
        participants=[endpoint_debater, network_debater, identity_debater],
        termination_condition=termination,
    )

    # Run the debate — agents respond to the initial brief in round-robin order
    result = await team.run(task=debate_brief)

    # Build transcript from all message objects
    transcript_lines = []
    for msg in result.messages:
        # autogen_agentchat 0.7.x uses .source and .content on message objects
        source = getattr(msg, "source", "unknown")
        content = getattr(msg, "content", str(msg))
        transcript_lines.append(f"{source}: {str(content)[:_SUMMARY_MAX_CHARS]}")

    return "\n".join(transcript_lines)


def _build_debate_brief(findings: list[AgentFinding]) -> str:
    """
    Build the initial task prompt for the debate — what agents read first.

    Args:
        findings: Agent findings to summarise for the debate.

    Returns:
        Formatted string summarising each agent's verdict and evidence.
    """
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
    """
    Parse the AutoGen transcript to extract the final consensus verdict.

    Looks for the last 'VERDICT: X' line in the transcript.
    If none found, returns the raw transcript (truncated).

    Args:
        transcript: Full debate transcript string.

    Returns:
        Compact summary string with the consensus verdict.
    """
    lines = transcript.split("\n")
    last_verdict = ""
    last_agent = ""

    for line in lines:
        upper = line.upper()
        if "VERDICT:" in upper:
            last_verdict = line.strip()
            # Extract speaker name (format: "AgentName: ... VERDICT: ...")
            if ":" in line:
                last_agent = line.split(":")[0].strip()

    if last_verdict:
        return f"Debate consensus from {last_agent}: {last_verdict}"

    # No VERDICT keyword found — return truncated raw transcript
    return transcript[:500]
