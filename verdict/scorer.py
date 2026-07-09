# sruthi and vishnu
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from loguru import logger
from shared.schemas import AgentFinding, HuntResult
_WEIGHTS: dict[str, float] = {
    "endpoint": 0.35,
    "network":  0.30,
    "intel":    0.20,
    "identity": 0.15,
}
_MIN_CONFIDENCE_THRESHOLD = 0.15
_THRESHOLD_BENIGN    = 0.30
_THRESHOLD_MALICIOUS = 0.60
class VerdictEngine:
    WEIGHTS = _WEIGHTS
    def score(self, findings: list[AgentFinding]) -> HuntResult:
        weighted_sum = 0.0
        weight_sum   = 0.0
        for finding in findings:
            if finding.confidence < _MIN_CONFIDENCE_THRESHOLD:
                logger.debug(
                    f"VerdictEngine: skipping {finding.agent_name} "
                    f"finding (confidence={finding.confidence:.2f} below threshold)"
                )
                continue
            weight = _WEIGHTS.get(finding.agent_name, 0.20)
            weighted_sum += finding.confidence * weight
            weight_sum   += weight
        if weight_sum > 0:
            score = round(weighted_sum / weight_sum, 3)
        else:
            score = 0.0
            logger.warning("VerdictEngine: no findings above confidence threshold")
        verdict = _score_to_verdict(score)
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
    if score >= _THRESHOLD_MALICIOUS:
        return "malicious"
    if score >= _THRESHOLD_BENIGN:
        return "suspicious"
    return "benign"
