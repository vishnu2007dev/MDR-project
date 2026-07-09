# sruthi and vishnu
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import Literal
from langgraph.graph import StateGraph, END
from loguru import logger
import time
from agents.graph_state import HuntState, make_initial_state
from agents.endpoint_agent import run_endpoint_node
from agents.network_agent import run_network_node
from agents.identity_agent import run_identity_node
from agents.intel_agent import run_intel_node
from agents.debate_node import run_debate_node
from collection.endpoint.wazuh_agent import WazuhAgent
from data.log_generator import LogGenerator
from data.metrics import metrics_db
from detection.rule_engine import RuleEngine
from memory.context_manager import HuntContext
from shared.config import settings
from shared.logger import setup_logger
from shared.schemas import Alert, AgentFinding, HuntResult
from soar.thehive_client import thehive_client
try:
    from siem.opensearch_client import OpenSearchClient
    _OS_CLIENT_AVAILABLE = True
except ImportError:
    _OS_CLIENT_AVAILABLE = False
_WEIGHTS: dict[str, float] = {
    "endpoint": 0.35,
    "network":  0.30,
    "identity": 0.15,
    "intel":    0.20,
}
_DEBATE_THRESHOLD = 0.3
class HuntCoordinator:
    def __init__(self) -> None:
        setup_logger()
        self._rule_engine = RuleEngine()
        self._log_gen = LogGenerator()
        self._wazuh_agent = WazuhAgent()
        if self._wazuh_agent.is_available():
            logger.info("HuntCoordinator: Wazuh live alert collection ready")
        else:
            logger.warning("HuntCoordinator: Wazuh unavailable — will use synthetic alerts")
        if _OS_CLIENT_AVAILABLE:
            self._os_client = OpenSearchClient()
            self._os_client.ensure_index()
        else:
            self._os_client = None
            logger.warning("OpenSearch client unavailable — will use synthetic alerts")
        self._graph = self._build_graph()
        logger.info("HuntCoordinator ready — LangGraph compiled successfully")
    def run_hunt(
        self,
        hypothesis: str = "",
        alerts: list[Alert] | None = None,
        use_synthetic: bool = False,
        n_alerts: int = 10,
    ) -> HuntResult:
        hunt_id = str(uuid.uuid4())
        hunt_start = time.monotonic()
        logger.info(f"Hunt {hunt_id[:8]} starting | hypothesis='{hypothesis}'")
        if alerts is None:
            alerts = self._fetch_alerts(use_synthetic, n_alerts)
        if not alerts:
            logger.warning(f"Hunt {hunt_id[:8]}: no alerts available, generating synthetic")
            alerts = self._log_gen.generate_batch(5, scenario="random")
        initial_state = make_initial_state(alerts=alerts, hypothesis=hypothesis)
        final_state: HuntState = self._graph.invoke(initial_state)
        result = final_state.get("result")
        if result is None:
            logger.error(f"Hunt {hunt_id[:8]}: verdict_node did not produce a result")
            result = self._make_error_result(hunt_id, final_state)
        duration_s = time.monotonic() - hunt_start
        debate_fired = bool(final_state.get("debate_triggered", False))
        logger.info(
            f"Hunt {hunt_id[:8]} complete — verdict={result.verdict}, "
            f"score={result.score:.3f}, duration={duration_s:.1f}s, "
            f"debate={'yes' if debate_fired else 'no'}"
        )
        metrics_db.record(
            result,
            duration_s=duration_s,
            debate_triggered=debate_fired,
        )
        if result.verdict in ("malicious", "suspicious"):
            case_id = thehive_client.create_case_from_hunt(result, hypothesis=hypothesis)
            if case_id:
                logger.info(f"Hunt {hunt_id[:8]}: TheHive case created — {case_id}")
        return result
    def _build_graph(self) -> "CompiledGraph":
        workflow = StateGraph(HuntState)
        workflow.add_node("pull_alerts",     self._pull_alerts_node)
        workflow.add_node("run_rule_engine", self._rule_engine_node)
        workflow.add_node("endpoint_node",   run_endpoint_node)
        workflow.add_node("network_node",    run_network_node)
        workflow.add_node("identity_node",   run_identity_node)
        workflow.add_node("debate_check",    self._debate_check_node)
        workflow.add_node("debate_node",     run_debate_node)
        workflow.add_node("intel_node",      run_intel_node)
        workflow.add_node("verdict_node",    self._verdict_node)
        workflow.set_entry_point("pull_alerts")
        workflow.add_edge("pull_alerts",     "run_rule_engine")
        workflow.add_edge("run_rule_engine", "endpoint_node")
        workflow.add_edge("endpoint_node",   "network_node")
        workflow.add_edge("network_node",    "identity_node")
        workflow.add_edge("identity_node",   "debate_check")
        workflow.add_conditional_edges(
            "debate_check",
            {
            },
        )
        workflow.add_edge("debate_node", "intel_node")
        workflow.add_edge("intel_node",  "verdict_node")
        workflow.add_edge("verdict_node", END)
        return workflow.compile()
    def _pull_alerts_node(self, state: HuntState) -> HuntState:
        if state.get("alerts"):
            logger.debug(f"pull_alerts: using {len(state['alerts'])} pre-loaded alerts")
            return state
        alerts = self._fetch_alerts(use_synthetic=False, n=10)
        logger.info(f"pull_alerts: fetched {len(alerts)} alerts from OpenSearch")
        return {**state, "alerts": alerts}
    def _rule_engine_node(self, state: HuntState) -> HuntState:
        alerts = state.get("alerts", [])
        tagged_alerts = self._rule_engine.match_batch(alerts)
        matched = sum(
            1 for a, b in zip(alerts, tagged_alerts)
            if len(a.tags) != len(b.tags)
        )
        if matched:
            logger.info(f"rule_engine: tagged {matched}/{len(alerts)} alerts with techniques")
        return {**state, "alerts": tagged_alerts}
    def _debate_check_node(self, state: HuntState) -> HuntState:
        findings = [
            state.get("endpoint_finding"),
            state.get("network_finding"),
            state.get("identity_finding"),
        ]
        valid_confidences = [
            f.confidence for f in findings
            if f is not None and f.confidence > 0.1
        ]
        if len(valid_confidences) < 2:
            return {**state, "debate_required": False}
        spread = max(valid_confidences) - min(valid_confidences)
        debate_required = spread > _DEBATE_THRESHOLD
        if debate_required:
            logger.info(
                f"debate_check: confidence spread={spread:.2f} > {_DEBATE_THRESHOLD} "
                f"→ debate required"
            )
        else:
            logger.debug(f"debate_check: confidence spread={spread:.2f} → no debate")
        return {**state, "debate_required": debate_required}
    def _verdict_node(self, state: HuntState) -> HuntState:
        hunt_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        findings_map: dict[str, AgentFinding | None] = {
            "endpoint": state.get("endpoint_finding"),
            "network":  state.get("network_finding"),
            "identity": state.get("identity_finding"),
            "intel":    state.get("intel_finding"),
        }
        all_findings = [f for f in findings_map.values() if f is not None]
        score = _calculate_score(findings_map)
        if state.get("debate_required"):
            score = max(0.0, score - 0.05)
            logger.debug(f"verdict: applied debate uncertainty penalty → score={score:.3f}")
        verdict = _score_to_verdict(score)
        all_techniques: list[str] = []
        seen_techs: set[str] = set()
        for finding in all_findings:
            if finding.mitre_technique not in seen_techs and finding.mitre_technique != "T0000":
                seen_techs.add(finding.mitre_technique)
                all_techniques.append(finding.mitre_technique)
        result = HuntResult(
            hunt_id=hunt_id,
            findings=all_findings,
            verdict=verdict,
            score=score,
            timestamp=now,
            mitre_techniques=all_techniques,
        )
        logger.info(
            f"verdict_node: hunt={hunt_id[:8]} "
            f"verdict={verdict} score={score:.3f} "
            f"techniques={all_techniques}"
        )
        return {**state, "result": result}
    @staticmethod
    def _should_debate(state: HuntState) -> Literal["debate", "no_debate"]:
        return "debate" if state.get("debate_required", False) else "no_debate"
    def _fetch_alerts(self, use_synthetic: bool, n: int = 10) -> list[Alert]:
        if use_synthetic:
            alerts = self._log_gen.generate_batch(n, scenario="random")
            logger.info(f"Generated {len(alerts)} synthetic alerts (forced)")
            return alerts
        if self._wazuh_agent.is_available():
            alerts = self._wazuh_agent.get_alerts(limit=n)
            if alerts:
                logger.info(f"Fetched {len(alerts)} live alerts from Wazuh")
                return alerts
            logger.info("Wazuh returned no alerts — trying OpenSearch")
        if self._os_client and self._os_client.is_available():
            alerts = self._os_client.search_recent(n=n)
            if alerts:
                logger.info(f"Fetched {len(alerts)} alerts from OpenSearch")
                return alerts
            logger.info("OpenSearch has no recent alerts — falling back to synthetic")
        alerts = self._log_gen.generate_batch(n, scenario="random")
        logger.info(f"Generated {len(alerts)} synthetic alerts (fallback)")
        return alerts
    @staticmethod
    def _make_error_result(hunt_id: str, state: HuntState) -> HuntResult:
        all_findings = [
            f for f in [
                state.get("endpoint_finding"),
                state.get("network_finding"),
                state.get("identity_finding"),
                state.get("intel_finding"),
            ]
            if f is not None
        ]
        return HuntResult(
            hunt_id=hunt_id,
            findings=all_findings,
            score=0.5,
            timestamp=datetime.now(timezone.utc),
            mitre_techniques=[],
        )
def _calculate_score(findings_map: dict[str, AgentFinding | None]) -> float:
    weighted_sum = 0.0
    total_weight = 0.0
    for agent_name, finding in findings_map.items():
        if finding is None:
            continue
        weight = _WEIGHTS.get(agent_name, 0.0)
        if finding.confidence < 0.15:
            logger.debug(
                f"_calculate_score: excluding fallback finding "
                f"from {agent_name} (confidence={finding.confidence})"
            )
            continue
        weighted_sum += weight * finding.confidence
        total_weight += weight
    if total_weight == 0:
        logger.warning("_calculate_score: all agent findings were fallbacks, returning 0.5")
        return 0.5
    return round(weighted_sum / total_weight, 3)
def _score_to_verdict(score: float) -> str:
    if score < 0.30:
        return "benign"
    if score < 0.60:
        return "suspicious"
    return "malicious"
