"""
agents/graph_state.py — Shared state that flows through the LangGraph workflow.

In LangGraph, a StateGraph requires a TypedDict that defines all the data
fields that nodes can read from and write to. Think of this as the shared
whiteboard in an incident response room:

  - The coordinator (pull_alerts node) writes to: alerts, hypothesis
  - Endpoint agent writes to: endpoint_finding
  - Network agent writes to: network_finding
  - Identity agent writes to: identity_finding
  - Each finding's IOCs are collected for the intel agent
  - The intel agent writes to: intel_finding
  - The debate_check node reads all three findings and writes to: debate_required
  - AutoGen debate node writes to: debate_transcript
  - The verdict node reads all four findings and writes to: result

Why TypedDict instead of a Pydantic model?
    LangGraph requires TypedDict for its state. Pydantic models don't work
    as LangGraph state out of the box because LangGraph needs to merge partial
    state updates (a node only updates its own field, not the entire state).
    We still use Pydantic for the individual findings — TypedDict just wraps them.

Why Optional for most fields?
    When a hunt starts, most fields are None. Each node fills in its own field.
    Using Optional with None defaults makes this explicit — you can check
    `if state["endpoint_finding"] is None` to know if that node has run.
"""

from __future__ import annotations

from typing import TypedDict, Optional

from shared.schemas import Alert, AgentFinding, HuntResult


class HuntState(TypedDict):
    """
    The shared state that flows between all nodes in the LangGraph workflow.

    Lifecycle:
        1. coordinator.py creates initial state with alerts + hypothesis
        2. Each agent node adds its finding
        3. debate_check fills in debate_required
        4. autogen_debate (conditional) fills in debate_transcript
        5. intel_agent fills in intel_finding
        6. verdict_node fills in result
        7. Coordinator reads result and stores/publishes it

    Fields:
        alerts:             List of Alert objects pulled from OpenSearch.
                            Max 10 per hunt — coordinator chunks larger sets.
        hypothesis:         The threat hypothesis for this hunt.
                            Example: "Possible credential theft from WORKSTATION-01"
                            Drives all four agents to focus their analysis.
        endpoint_finding:   Output of the Endpoint Analyst agent.
        network_finding:    Output of the Network Analyst agent.
        identity_finding:   Output of the Identity Analyst agent.
        intel_finding:      Output of the Threat Intel Analyst agent.
                            Receives IOCs from all three preceding agents.
        debate_required:    Set to True by debate_check if endpoint, network,
                            and identity findings have high spread (>0.3) in
                            confidence. Triggers the AutoGen debate node.
        debate_transcript:  Full text of the AutoGen multi-round debate.
                            Stored for audit trail and agent reasoning quality scoring.
        result:             Final HuntResult after verdict scoring.
                            None until the verdict_node runs.
        error:              Set to a non-empty string if a node fails.
                            Coordinator checks this to short-circuit the hunt.
    """

    alerts:             list[Alert]
    hypothesis:         str
    endpoint_finding:   Optional[AgentFinding]
    network_finding:    Optional[AgentFinding]
    identity_finding:   Optional[AgentFinding]
    intel_finding:      Optional[AgentFinding]
    debate_required:    bool
    debate_transcript:  str
    debate_triggered:   bool    # Phase 3: True once AutoGen debate ran
    debate_result:      str     # Phase 3: consensus summary from debate
    result:             Optional[HuntResult]
    error:              str


def make_initial_state(
    alerts: list[Alert],
    hypothesis: str = "",
) -> HuntState:
    """
    Create a clean initial HuntState with all optional fields set to None/empty.

    Use this instead of constructing the TypedDict directly — it ensures all
    required fields are present with safe defaults and prevents KeyError later.

    Args:
        alerts:     The alerts for this hunt (already fetched from OpenSearch).
        hypothesis: Optional threat hypothesis string.

    Returns:
        HuntState with alerts loaded and all agent fields empty.
    """
    return HuntState(
        alerts=alerts,
        hypothesis=hypothesis,
        endpoint_finding=None,
        network_finding=None,
        identity_finding=None,
        intel_finding=None,
        debate_required=False,
        debate_transcript="",
        debate_triggered=False,
        debate_result="",
        result=None,
        error="",
    )
