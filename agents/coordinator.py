"""
agents/coordinator.py — LangGraph StateGraph workflow orchestrator.

This is the central orchestration file. It defines the full hunt workflow
as a directed graph where:
  - Nodes = agent functions (endpoint, network, identity, intel, verdict)
  - Edges = the flow of HuntState between nodes
  - Conditional edges = routing decisions (debate needed?)

Graph structure:
  START
    ↓
  pull_alerts          ← fetches alerts from OpenSearch (or uses provided)
    ↓
  run_rule_engine      ← tags alerts with Sigma/YARA matches
    ↓
  endpoint_node ─┐
  network_node  ─┤    (conceptually parallel; LangGraph runs sequentially)
  identity_node ─┘
    ↓
  debate_check         ← conditional: debate if confidence spread > 0.3
    ↓ (agree)   ↓ (disagree)
               autogen_debate_node   (Phase 3 — stub in Phase 2)
    ↓             ↓
  intel_node           ← correlates IOCs against threat intelligence
    ↓
  verdict_node         ← scores findings, produces HuntResult
    ↓
  END

Why LangGraph instead of a simple function chain?
  - StateGraph makes the conditional routing (debate vs. no debate) explicit
  - Each node only writes its own field — clean separation of concerns
  - The graph can be visualised and debugged with LangGraph's built-in tools
  - Enables future async execution of endpoint/network/identity in parallel
  - Checkpointing: LangGraph can resume from any node if one crashes

Verdict scoring weights (from plan.md):
  Endpoint  → 0.35
  Network   → 0.30
  Identity  → 0.15
  Intel     → 0.20
  
  Score thresholds:
    < 0.3  → benign
    0.3–0.6 → suspicious
    > 0.6  → malicious
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Callable, Literal, Optional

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
from soar.iris_client import iris_client

# Progress callback: (stage_id, human_message, progress_0_to_1)
ProgressCallback = Callable[[str, str, float], None]

# Human-readable labels shown in the Hunt UI while each node runs
_STAGE_LABELS: dict[str, tuple[str, float]] = {
    "pull_alerts":     ("Alert package ready — confirming inputs", 0.08),
    "run_rule_engine": ("Sigma + YARA rule engine tagging alerts", 0.14),
    "endpoint_node":   ("Endpoint agent starting (phi3)", 0.22),
    "network_node":    ("Network agent starting (phi3)", 0.40),
    "identity_node":   ("Identity agent starting (phi3)", 0.56),
    "debate_check":    ("Checking whether agents disagree", 0.64),
    "debate_node":     ("AutoGen debate — agents arguing consensus", 0.70),
    "intel_node":      ("Intel agent — MISP / OpenCTI / Cortex + phi3", 0.78),
    "verdict_node":    ("Verdict engine scoring findings", 0.92),
}

# These will raise ImportError clearly if opensearch-py is not installed
try:
    from siem.opensearch_client import OpenSearchClient
    _OS_CLIENT_AVAILABLE = True
except ImportError:
    _OS_CLIENT_AVAILABLE = False

# ── Verdict scoring weights ───────────────────────────────────────────────────
# Must sum to 1.0. These weights reflect the relative signal quality of each
# agent's telemetry source in a typical enterprise SOC environment.
_WEIGHTS: dict[str, float] = {
    "endpoint": 0.35,
    "network":  0.30,
    "identity": 0.15,
    "intel":    0.20,
}

# Confidence spread threshold: if max_confidence - min_confidence > this value,
# the agents disagree enough to trigger the AutoGen debate (Phase 3).
_DEBATE_THRESHOLD = 0.3


class HuntCoordinator:
    """
    Orchestrates a complete threat hunt using LangGraph StateGraph.

    This class:
      1. Builds the StateGraph at __init__ time
      2. Compiles it into an executable workflow
      3. Exposes run_hunt() as the single entry point for a hunt

    Usage:
        coordinator = HuntCoordinator()
        result = coordinator.run_hunt(hypothesis="Possible LSASS dump")
        print(result.verdict, result.score)
    """

    def __init__(self) -> None:
        """
        Build and compile the LangGraph StateGraph.

        Also initialises shared components:
          - RuleEngine: loads Sigma/YARA rules from disk
          - OpenSearchClient: connects to SIEM
          - LogGenerator: used when OpenSearch is unavailable
        """
        setup_logger()

        self._rule_engine = RuleEngine()
        self._log_gen = LogGenerator()

        # Wazuh agent for live endpoint alert collection
        self._wazuh_agent = WazuhAgent()
        if self._wazuh_agent.is_available():
            logger.info("HuntCoordinator: Wazuh live alert collection ready")
        else:
            logger.warning("HuntCoordinator: Wazuh unavailable — will use synthetic alerts")

        # OpenSearchClient is optional — fall back to synthetic data if unavailable
        if _OS_CLIENT_AVAILABLE:
            self._os_client = OpenSearchClient()
            self._os_client.ensure_index()
        else:
            self._os_client = None
            logger.warning("OpenSearch client unavailable — will use synthetic alerts")

        # Build and compile the graph
        self._progress_cb: Optional[ProgressCallback] = None
        self._graph = self._build_graph()
        logger.info("HuntCoordinator ready — LangGraph compiled successfully")

    def _notify(self, stage: str, message: str | None = None, progress: float | None = None) -> None:
        """Fire the optional UI progress callback (safe no-op if unset)."""
        if not self._progress_cb:
            return
        label, default_pct = _STAGE_LABELS.get(stage, (stage, progress or 0.5))
        try:
            self._progress_cb(stage, message or label, progress if progress is not None else default_pct)
        except Exception as exc:
            logger.debug(f"progress callback error: {exc}")

    def _tracked(self, stage: str, fn: Callable):
        """Wrap a graph node so the UI is notified when that stage starts."""
        def _inner(state: HuntState) -> HuntState:
            self._notify(stage)
            return fn(state)
        _inner.__name__ = getattr(fn, "__name__", stage)
        return _inner

    def run_hunt(
        self,
        hypothesis: str = "",
        alerts: list[Alert] | None = None,
        use_synthetic: bool = False,
        n_alerts: int = 10,
        on_progress: Optional[ProgressCallback] = None,
    ) -> HuntResult:
        """
        Execute a complete threat hunt and return the final result.

        Args:
            hypothesis:    Optional threat hypothesis to focus agents.
            alerts:        Optional pre-loaded alert list.
            use_synthetic: Force use of synthetic alerts (for testing).
            n_alerts:      How many alerts to include.
            on_progress:   Optional callback(stage_id, message, progress)
                           called as each graph node starts — used by the UI.

        Returns:
            HuntResult with verdict, score, findings, and MITRE techniques.
        """
        hunt_id = str(uuid.uuid4())
        hunt_start = time.monotonic()
        self._progress_cb = on_progress
        logger.info(f"Hunt {hunt_id[:8]} starting | hypothesis='{hypothesis}'")

        try:
            # Fetch or generate alerts
            if alerts is None:
                self._notify("prepare", "Fetching alerts (Wazuh → OpenSearch → synthetic)", 0.04)
                alerts, _source = self.prepare_alerts(use_synthetic, n_alerts)

            if not alerts:
                logger.warning(f"Hunt {hunt_id[:8]}: no alerts available, generating synthetic")
                alerts = self._log_gen.generate_batch(5, scenario="random")
                alerts = self._rule_engine.match_batch(alerts)

            # Build the initial state
            initial_state = make_initial_state(alerts=alerts, hypothesis=hypothesis)

            # Stream graph updates so we learn when each node finishes, then
            # announce the next stage via the wrapped node _notify at start.
            final_state: HuntState | None = None
            for chunk in self._graph.stream(initial_state, stream_mode="values"):
                final_state = chunk

            if final_state is None:
                final_state = self._graph.invoke(initial_state)

            # The verdict_node populates result — if it failed, build a fallback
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

            # Phase 3: record metrics for evaluation and reporting
            self._notify("metrics", "Recording hunt metrics", 0.95)
            metrics_db.record(
                result,
                duration_s=duration_s,
                debate_triggered=debate_fired,
            )

            # Phase 4: auto-create IRIS case for malicious or suspicious verdicts
            if result.verdict in ("malicious", "suspicious"):
                self._notify("iris", "Creating DFIR-IRIS investigation case", 0.97)
                case_id = iris_client.create_case_from_hunt(result, hypothesis=hypothesis)
                if case_id:
                    result = result.model_copy(update={"case_id": case_id})
                    logger.info(f"Hunt {hunt_id[:8]}: IRIS case created — {case_id}")
                    self._notify("iris", f"IRIS case created — #{case_id}", 0.98)
                else:
                    self._notify("iris", "IRIS case skipped (API unavailable)", 0.98)
            else:
                self._notify("iris", "Benign — no IRIS case needed", 0.98)

            self._notify("done", f"Hunt complete — {result.verdict.upper()}", 1.0)
            return result
        finally:
            self._progress_cb = None

    # ── Graph construction ────────────────────────────────────────────────────

    def _build_graph(self) -> "CompiledGraph":
        """
        Construct the LangGraph StateGraph and compile it.

        Each node is a function that takes HuntState and returns a partial
        HuntState dict (only the fields it modifies). LangGraph merges
        partial updates into the shared state automatically.

        Returns:
            Compiled, executable graph.
        """
        # Create the StateGraph — typed to HuntState so it knows all valid fields
        workflow = StateGraph(HuntState)

        # Add all nodes — wrapped so the UI sees each stage as it starts
        workflow.add_node("pull_alerts",     self._tracked("pull_alerts",     self._pull_alerts_node))
        workflow.add_node("run_rule_engine", self._tracked("run_rule_engine", self._rule_engine_node))
        workflow.add_node("endpoint_node",   self._tracked("endpoint_node",   run_endpoint_node))
        workflow.add_node("network_node",    self._tracked("network_node",    run_network_node))
        workflow.add_node("identity_node",   self._tracked("identity_node",   run_identity_node))
        workflow.add_node("debate_check",    self._tracked("debate_check",    self._debate_check_node))
        workflow.add_node("debate_node",     self._tracked("debate_node",     run_debate_node))
        workflow.add_node("intel_node",      self._tracked("intel_node",      run_intel_node))
        workflow.add_node("verdict_node",    self._tracked("verdict_node",    self._verdict_node))

        # ── Define edges (execution order) ────────────────────────────────────
        # Set the entry point
        workflow.set_entry_point("pull_alerts")

        # Linear chain up to the three analyst agents
        workflow.add_edge("pull_alerts",     "run_rule_engine")
        workflow.add_edge("run_rule_engine", "endpoint_node")
        workflow.add_edge("endpoint_node",   "network_node")
        workflow.add_edge("network_node",    "identity_node")
        workflow.add_edge("identity_node",   "debate_check")

        # Conditional edge: route to debate or skip directly to intel
        workflow.add_conditional_edges(
            "debate_check",
            self._should_debate,         # routing function
            {
                "debate":     "debate_node",   # agents disagree
                "no_debate":  "intel_node",    # agents agree
            },
        )

        # After debate (if any), always go to intel
        workflow.add_edge("debate_node", "intel_node")

        # Intel → Verdict → END
        workflow.add_edge("intel_node",  "verdict_node")
        workflow.add_edge("verdict_node", END)

        return workflow.compile()

    # ── Node implementations ──────────────────────────────────────────────────

    def _pull_alerts_node(self, state: HuntState) -> HuntState:
        """
        Node: Pull fresh alerts from OpenSearch.

        If alerts are already in state (caller provided them), this node
        is a no-op. Otherwise it fetches from OpenSearch or generates synthetic.

        Args:
            state: Current HuntState.

        Returns:
            Updated HuntState — alerts field populated if it was empty.
        """
        # If the caller already provided alerts, don't overwrite them
        if state.get("alerts"):
            logger.debug(f"pull_alerts: using {len(state['alerts'])} pre-loaded alerts")
            return state

        alerts, source = self._fetch_alerts(use_synthetic=False, n=10)
        logger.info(f"pull_alerts: fetched {len(alerts)} alerts from {source}")
        return {**state, "alerts": alerts}

    def _rule_engine_node(self, state: HuntState) -> HuntState:
        """
        Node: Run Sigma + YARA rules against all alerts.

        Pre-tags alerts with MITRE technique IDs before agents see them.
        Agents receive richer data and can anchor their reasoning on
        confirmed rule matches.

        Args:
            state: HuntState with alerts populated.

        Returns:
            HuntState with alerts having updated tags from rule matches.
        """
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
        """
        Node: Check if the three analyst agents' confidences diverge enough
        to warrant an AutoGen debate.

        Debate is triggered when:
          max(confidence) - min(confidence) > _DEBATE_THRESHOLD

        Example: endpoint=0.85, network=0.20, identity=0.50
          → spread = 0.85 - 0.20 = 0.65 > 0.3 → debate required

        This means agents have very different views on the severity —
        the AutoGen debate will have them argue until consensus is reached.

        Args:
            state: HuntState with endpoint, network, identity findings.

        Returns:
            HuntState with debate_required set.
        """
        findings = [
            state.get("endpoint_finding"),
            state.get("network_finding"),
            state.get("identity_finding"),
        ]

        # Filter out None (failed agents) and fallback 0.1 findings
        valid_confidences = [
            f.confidence for f in findings
            if f is not None and f.confidence > 0.1
        ]

        if len(valid_confidences) < 2:
            # Can't meaningfully check spread with fewer than 2 findings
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
        """
        Node: Compute the final weighted verdict from all four findings.

        Scoring formula:
          score = Σ (weight_i × confidence_i) / Σ weight_i_for_non_None_findings

        This normalises when some agents failed (returned fallback 0.1 findings
        are excluded from the weighted average to avoid score suppression).

        Thresholds:
          score < 0.30  → benign
          0.30 ≤ score < 0.60 → suspicious
          score ≥ 0.60 → malicious

        Args:
            state: HuntState with all four findings populated.

        Returns:
            HuntState with result (HuntResult) populated.
        """
        hunt_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        findings_map: dict[str, AgentFinding | None] = {
            "endpoint": state.get("endpoint_finding"),
            "network":  state.get("network_finding"),
            "identity": state.get("identity_finding"),
            "intel":    state.get("intel_finding"),
        }

        # Build list of all non-None findings for the result object
        all_findings = [f for f in findings_map.values() if f is not None]

        # Calculate weighted average score
        score = _calculate_score(findings_map)

        # Apply uncertainty penalty if debate was required (agents disagreed)
        if state.get("debate_required"):
            score = max(0.0, score - 0.05)
            logger.debug(f"verdict: applied debate uncertainty penalty → score={score:.3f}")

        # Map score to verdict label
        verdict = _score_to_verdict(score)

        # Collect all unique MITRE techniques from all findings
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

    # ── Routing functions ─────────────────────────────────────────────────────

    @staticmethod
    def _should_debate(state: HuntState) -> Literal["debate", "no_debate"]:
        """
        Routing function for the conditional edge after debate_check.

        LangGraph calls this function to decide which branch to take.
        Must return a string matching one of the keys in add_conditional_edges().

        Args:
            state: Current HuntState with debate_required set.

        Returns:
            "debate" or "no_debate".
        """
        return "debate" if state.get("debate_required", False) else "no_debate"

    # ── Public utilities (UI / callers) ───────────────────────────────────────

    def prepare_alerts(
        self,
        use_synthetic: bool = False,
        n: int = 10,
    ) -> tuple[list[Alert], str]:
        """
        Fetch alerts, run Sigma/YARA tagging, and return them with a source label.

        Used by the Hunt UI Input Preview so the operator sees exactly what
        will be passed into the agent pipeline before (and during) the hunt.

        Returns:
            (tagged_alerts, source_label) where source_label is one of:
            'wazuh' | 'opensearch' | 'synthetic' | 'synthetic (forced)'.
        """
        alerts, source = self._fetch_alerts(use_synthetic, n)
        if not alerts:
            alerts = self._log_gen.generate_batch(max(n, 5), scenario="random")
            source = "synthetic (fallback)"
        tagged = self._rule_engine.match_batch(alerts)
        return tagged, source

    # ── Private utilities ─────────────────────────────────────────────────────

    def _fetch_alerts(self, use_synthetic: bool, n: int = 10) -> tuple[list[Alert], str]:
        """
        Fetch alerts with a 3-tier fallback hierarchy:
          1. Wazuh Manager REST API (live endpoint alerts)
          2. OpenSearch SIEM index (indexed alerts from all sources)
          3. Synthetic log generator (demo/testing fallback)

        Args:
            use_synthetic: Force synthetic generation (skips tiers 1 and 2).
            n:             Number of alerts to fetch.

        Returns:
            (alerts, source_label) from the first available source.
        """
        if use_synthetic:
            alerts = self._log_gen.generate_batch(n, scenario="random")
            logger.info(f"Generated {len(alerts)} synthetic alerts (forced)")
            return alerts, "synthetic (forced)"

        # Tier 1: try Wazuh live pull (Indexer)
        if self._wazuh_agent.is_available():
            alerts = self._wazuh_agent.get_alerts(limit=n)
            # Ignore low-signal SCA-only batches when ART evidence exists —
            # prefer real attack simulation results for the hunt.
            from attack_sim.art_alerts import load_recent_art_alerts
            art_alerts = load_recent_art_alerts(max_age_minutes=90, limit=n)
            if art_alerts:
                logger.info(f"Using {len(art_alerts)} Atomic Red Team alert(s) as live input")
                return art_alerts, "atomic_red_team"
            if alerts:
                logger.info(f"Fetched {len(alerts)} live alerts from Wazuh indexer")
                return alerts, "wazuh"
            logger.info("Wazuh returned no alerts — trying OpenSearch")

        # Tier 1b: ART results even if Wazuh API is down
        from attack_sim.art_alerts import load_recent_art_alerts
        art_alerts = load_recent_art_alerts(max_age_minutes=90, limit=n)
        if art_alerts:
            logger.info(f"Using {len(art_alerts)} Atomic Red Team alert(s) as live input")
            return art_alerts, "atomic_red_team"

        # Tier 2: try OpenSearch soc-alerts index
        if self._os_client and self._os_client.is_available():
            alerts = self._os_client.search_recent(n=n)
            if alerts:
                logger.info(f"Fetched {len(alerts)} alerts from OpenSearch")
                return alerts, "opensearch"
            logger.info("OpenSearch has no recent alerts — falling back to synthetic")

        # Tier 3: synthetic fallback
        alerts = self._log_gen.generate_batch(n, scenario="random")
        logger.info(f"Generated {len(alerts)} synthetic alerts (fallback)")
        return alerts, "synthetic (fallback)"

    @staticmethod
    def _make_error_result(hunt_id: str, state: HuntState) -> HuntResult:
        """
        Create a minimal HuntResult when the verdict node failed entirely.

        This should never happen in normal operation since every node has
        fallback error handling, but it's the last safety net.
        """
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
            verdict="suspicious",   # conservative default on error
            score=0.5,
            timestamp=datetime.now(timezone.utc),
            mitre_techniques=[],
        )


# ── Scoring helpers ───────────────────────────────────────────────────────────

def _calculate_score(findings_map: dict[str, AgentFinding | None]) -> float:
    """
    Compute the weighted average confidence score from agent findings.

    Fallback findings (confidence < 0.15, indicating agent failure rather
    than genuine low confidence) are excluded from the weighted average.
    This prevents a failed agent from dragging down a high-confidence result.

    Args:
        findings_map: Dict mapping agent_name to AgentFinding | None.

    Returns:
        Weighted average confidence score between 0.0 and 1.0.
    """
    weighted_sum = 0.0
    total_weight = 0.0

    for agent_name, finding in findings_map.items():
        if finding is None:
            continue

        weight = _WEIGHTS.get(agent_name, 0.0)

        # Exclude fallback findings from the weighted average
        # (fallbacks have confidence=0.1, real low confidence is ≥0.15)
        if finding.confidence < 0.15:
            logger.debug(
                f"_calculate_score: excluding fallback finding "
                f"from {agent_name} (confidence={finding.confidence})"
            )
            continue

        weighted_sum += weight * finding.confidence
        total_weight += weight

    if total_weight == 0:
        # All agents failed or returned fallbacks — cannot score
        logger.warning("_calculate_score: all agent findings were fallbacks, returning 0.5")
        return 0.5

    return round(weighted_sum / total_weight, 3)


def _score_to_verdict(score: float) -> str:
    """
    Map a numeric confidence score to a verdict label.

    Thresholds (from plan.md):
      < 0.30  → benign
      0.30–0.60 → suspicious
      > 0.60 → malicious

    Args:
        score: Weighted confidence score between 0.0 and 1.0.

    Returns:
        One of: 'benign', 'suspicious', 'malicious'.
    """
    if score < 0.30:
        return "benign"
    if score < 0.60:
        return "suspicious"
    return "malicious"
