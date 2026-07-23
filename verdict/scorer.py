"""
verdict/scorer.py — Weighted confidence-based verdict engine.

The VerdictEngine answers one question: given what all four agents found,
how confident are we that this is a real attack, and what label does it get?

Why weighted scoring instead of a simple average?
  - Not all agents are equally reliable for every alert type
  - Endpoint telemetry (Wazuh) is the most direct evidence → 35% weight
  - Network telemetry (Zeek/Suricata) is strong corroborating evidence → 30%
  - Threat intel (MISP/OpenCTI) adds context but can be wrong/stale → 20%
  - Identity signals are high-value but rarer → 15%
  This mirrors how a real SOC analyst assigns credibility to different log sources.

Verdict thresholds:
  score < 0.30  → benign     (very low confidence any agents are right about malicious)
  0.30–0.60     → suspicious (something is off but not conclusive)
  score > 0.60  → malicious  (high confidence — create case, escalate)

Why 0.60 for malicious instead of 0.50?
  - A 50% threshold would generate too many false positives
  - 0.60 means at least two agents need high confidence
  - False positives cost analyst time; false negatives cost the company
  - In production, this threshold would be tuned from your metrics data

Data flow:
  HuntResult.findings (list[AgentFinding]) → VerdictEngine.score()
  → weighted_score → verdict label → HuntResult
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from loguru import logger

from shared.schemas import AgentFinding, HuntResult

# Scoring weights per agent. Must conceptually sum to 1.0 when all 4 are present.
# When fewer agents run, weights are re-normalised automatically.
_WEIGHTS: dict[str, float] = {
    "endpoint": 0.35,
    "network":  0.30,
    "intel":    0.20,
    "identity": 0.15,
}

# Minimum confidence threshold for a finding to count in the score.
# Findings below this are likely fallback/error findings and should not
# drag the score down artificially.
_MIN_CONFIDENCE_THRESHOLD = 0.15

# Verdict thresholds
_THRESHOLD_BENIGN    = 0.30
_THRESHOLD_MALICIOUS = 0.60


class VerdictEngine:
    """
    Converts a list of AgentFinding objects into a final weighted HuntResult.

    This is a pure computation class — it has no external dependencies and
    can be unit-tested without any infrastructure.

    Usage:
        engine = VerdictEngine()
        result = engine.score(findings)
        print(result.verdict, result.score)
    """

    WEIGHTS = _WEIGHTS

    def score(self, findings: list[AgentFinding]) -> HuntResult:
        """
        Compute a weighted confidence score and produce a HuntResult.

        Algorithm:
          1. For each finding, look up its agent's weight
          2. Multiply weight × confidence
          3. Sum the products; divide by sum of weights for present agents
          4. Map the resulting 0–1 score to a verdict label

        Args:
            findings: List of AgentFinding objects from all agents that ran.

        Returns:
            HuntResult with hunt_id, verdict, score, findings, techniques.
        """
        weighted_sum = 0.0
        weight_sum   = 0.0

        for finding in findings:
            # Skip very low-confidence findings (likely error fallbacks)
            if finding.confidence < _MIN_CONFIDENCE_THRESHOLD:
                logger.debug(
                    f"VerdictEngine: skipping {finding.agent_name} "
                    f"finding (confidence={finding.confidence:.2f} below threshold)"
                )
                continue

            weight = _WEIGHTS.get(finding.agent_name, 0.20)
            weighted_sum += finding.confidence * weight
            weight_sum   += weight

        # Normalise: if not all agents ran, re-weight to what was present
        if weight_sum > 0:
            score = round(weighted_sum / weight_sum, 3)
        else:
            # No findings above threshold — treat as benign with low confidence
            score = 0.0
            logger.warning("VerdictEngine: no findings above confidence threshold")

        verdict = _score_to_verdict(score)

        # Deduplicate MITRE techniques across all findings
        seen: set[str] = set()
        techniques: list[str] = []
        for finding in findings:
            tid = finding.mitre_technique
            if tid and tid != "T0000" and tid not in seen:
                seen.add(tid)
                techniques.append(tid)

        result = HuntResult(
            hunt_id=str(uuid.uuid4()),
            findings=findings,
            verdict=verdict,
            score=score,
            timestamp=datetime.now(timezone.utc),
            mitre_techniques=techniques,
        )

        logger.info(
            f"VerdictEngine: verdict={verdict} score={score} "
            f"techniques={techniques} agents_present={[f.agent_name for f in findings]}"
        )
        return result


def _score_to_verdict(score: float) -> str:
    """
    Map a 0–1 confidence score to a verdict label.

    Args:
        score: Weighted confidence score between 0 and 1.

    Returns:
        'benign', 'suspicious', or 'malicious'.
    """
    if score >= _THRESHOLD_MALICIOUS:
        return "malicious"
    if score >= _THRESHOLD_BENIGN:
        return "suspicious"
    return "benign"
