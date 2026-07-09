# sruthi and vishnu
from datetime import datetime, timezone
import pytest
from shared.schemas import AgentFinding, HuntResult
from verdict.scorer import VerdictEngine
def _make_finding(agent_name: str, confidence: float, technique: str = "T1003.001") -> AgentFinding:
    return AgentFinding(
        agent_name=agent_name,
        summary=f"Test finding from {agent_name} agent",
        confidence=confidence,
        mitre_technique=technique,
        recommended_action="No action needed (test)",
    )
class TestVerdictEngine:
    def setup_method(self):
        self.engine = VerdictEngine()
    def test_malicious_verdict_high_confidence(self):
        findings = [
            _make_finding("endpoint", 0.9),
            _make_finding("network",  0.85),
            _make_finding("identity", 0.8),
            _make_finding("intel",    0.75),
        ]
        result = self.engine.score(findings)
        assert result.verdict == "malicious"
        assert result.score > 0.60
    def test_benign_verdict_low_confidence(self):
        findings = [
            _make_finding("endpoint", 0.1),
            _make_finding("network",  0.15),
            _make_finding("identity", 0.1),
            _make_finding("intel",    0.2),
        ]
        result = self.engine.score(findings)
        assert result.verdict == "benign"
        assert result.score < 0.30
    def test_suspicious_verdict_mid_confidence(self):
        findings = [
            _make_finding("endpoint", 0.5),
            _make_finding("network",  0.45),
            _make_finding("identity", 0.4),
            _make_finding("intel",    0.35),
        ]
        result = self.engine.score(findings)
        assert result.verdict == "suspicious"
        assert 0.30 <= result.score < 0.60
    def test_weighted_scoring_formula(self):
        findings = [
            _make_finding("endpoint", 0.9),
            _make_finding("network",  0.8),
            _make_finding("intel",    0.7),
            _make_finding("identity", 0.6),
        ]
        result = self.engine.score(findings)
        expected = round((0.9*0.35 + 0.8*0.30 + 0.7*0.20 + 0.6*0.15) / 1.0, 3)
        assert abs(result.score - expected) < 0.01
    def test_partial_agents_weight_renormalisation(self):
        findings = [
            _make_finding("endpoint", 0.9),
            _make_finding("network",  0.9),
        ]
        result = self.engine.score(findings)
        assert abs(result.score - 0.9) < 0.01
        assert result.verdict == "malicious"
    def test_empty_findings_returns_benign(self):
        result = self.engine.score([])
        assert result.verdict == "benign"
        assert result.score == 0.0
    def test_mitre_technique_deduplication(self):
        findings = [
            _make_finding("endpoint", 0.8, "T1003.001"),
            _make_finding("network",  0.7, "T1003.001"),
            _make_finding("intel",    0.6, "T1071.001"),
        ]
        result = self.engine.score(findings)
        assert result.mitre_techniques.count("T1003.001") == 1
        assert "T1071.001" in result.mitre_techniques
    def test_t0000_excluded_from_techniques(self):
        findings = [
            _make_finding("endpoint", 0.8, "T0000"),
            _make_finding("network",  0.7, "T1071.001"),
        ]
        result = self.engine.score(findings)
        assert "T0000" not in result.mitre_techniques
        assert "T1071.001" in result.mitre_techniques
    def test_result_is_hunt_result_type(self):
        result = self.engine.score([_make_finding("endpoint", 0.5)])
        assert isinstance(result, HuntResult)
    def test_low_confidence_findings_excluded_from_scoring(self):
        findings = [
        ]
        result = self.engine.score(findings)
        assert result.verdict == "malicious"
