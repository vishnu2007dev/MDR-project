# sruthi and vishnu
from __future__ import annotations
from typing import TypedDict, Optional
from shared.schemas import Alert, AgentFinding, HuntResult
class HuntState(TypedDict):
    alerts:             list[Alert]
    hypothesis:         str
    endpoint_finding:   Optional[AgentFinding]
    network_finding:    Optional[AgentFinding]
    identity_finding:   Optional[AgentFinding]
    intel_finding:      Optional[AgentFinding]
    debate_required:    bool
    debate_transcript:  str
    result:             Optional[HuntResult]
    error:              str
def make_initial_state(
    alerts: list[Alert],
    hypothesis: str = "",
) -> HuntState:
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
