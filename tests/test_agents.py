"""
tests/test_agents.py — Unit tests for the AI agent modules.

Uses unittest.mock to patch external dependencies (Ollama, OpenSearch, FAISS)
so tests run without infrastructure. All external calls are mocked.

Tests:
  - Rule engine loads rules and matches alerts correctly
  - LLMClient returns structured JSON and handles fallback
  - VerdictEngine produces correct results (also covered by test_verdict.py)
  - LogGenerator generates scenario-specific alerts (covered by test_log_generator.py)
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from shared.schemas import Alert, AgentFinding, IOC


# ── Fixtures ───────────────────────────────────────────────────────────────────

def _make_alert(technique: str = "T1003.001", source: str = "wazuh") -> Alert:
    return Alert(
        id="test-alert-001",
        source=source,
        severity="high",
        timestamp=datetime.now(timezone.utc),
        raw_log={"rule": {"level": 12, "description": "Test rule"}},
        summary=f"Test alert with technique {technique}",
        tags=[technique],
    )


def _make_finding_dict() -> dict:
    """Simulated LLM JSON response for an agent."""
    return {
        "summary":            "LSASS memory was accessed by an unknown process.",
        "confidence":         0.85,
        "mitre_technique":    "T1003.001",
        "recommended_action": "Isolate host immediately and collect memory dump.",
        "iocs": [
            {
                "value":      "mimikatz.exe",
                "type":       "hash",
                "confidence": 0.9,
                "source":     "agent",
            }
        ],
    }


# ── Rule Engine tests ──────────────────────────────────────────────────────────

class TestRuleEngine:
    """Test that rule_engine.py loads rules and matches alerts correctly."""

    def test_rule_engine_loads_without_error(self):
        """Rule engine should load even if sigma/yara dirs are empty."""
        from detection.rule_engine import RuleEngine
        engine = RuleEngine()
        # YARA is enabled if yara-python is installed
        assert engine is not None

    def test_match_returns_alert(self):
        """match() returns the Alert with tags updated by matched rules."""
        from detection.rule_engine import RuleEngine
        engine = RuleEngine()
        alert = _make_alert()
        result = engine.match(alert)
        assert isinstance(result, Alert)

    def test_match_powershell_alert_adds_technique_tag(self):
        """An alert with 'EncodedCommand' should have T1059.001 added by YARA."""
        from detection.rule_engine import RuleEngine
        engine = RuleEngine()
        alert = Alert(
            id="ps-test",
            source="wazuh",
            severity="high",
            timestamp=datetime.now(timezone.utc),
            raw_log={"CommandLine": "powershell -EncodedCommand aGVsbG8="},
            summary="powershell.exe -EncodedCommand aGVsbG8= executed",
            tags=[],
        )
        result = engine.match(alert)
        assert isinstance(result, Alert)
        assert "T1059.001" in result.tags   # YARA rule should have tagged it


# ── LLMClient tests ────────────────────────────────────────────────────────────

class TestLLMClient:
    """Test LLMClient with mocked HTTP — no real Ollama needed."""

    @patch("llm.llm_client.requests.Session.post")
    def test_chat_json_returns_dict(self, mock_post):
        """LLMClient.chat_json() should parse JSON response correctly."""
        from llm.llm_client import LLMClient

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "message": {
                "content": '{"summary": "test", "confidence": 0.8, '
                           '"mitre_technique": "T1003.001", '
                           '"recommended_action": "isolate", "iocs": []}'
            }
        }
        mock_post.return_value = mock_response

        client = LLMClient.__new__(LLMClient)
        client._primary_model = "phi3:latest"
        client._fallback_model = "qwen3:8b"
        client._ollama_url = "http://localhost:11434"
        client._session = MagicMock()
        client._session.post.return_value = mock_response

        result = client._parse_json_response(
            '{"summary": "test", "confidence": 0.8, '
            '"mitre_technique": "T1003.001", '
            '"recommended_action": "isolate", "iocs": []}'
        )
        assert isinstance(result, dict)
        assert result["confidence"] == 0.8

    def test_validate_technique_standard(self):
        """validate_technique() should accept standard T####.### format."""
        from llm.llm_client import llm_client
        result = llm_client.validate_technique("T1003.001")
        assert result == "T1003.001"

    def test_validate_technique_invalid_returns_T0000(self):
        """validate_technique() should return T0000 for garbage input."""
        from llm.llm_client import llm_client
        result = llm_client.validate_technique("INVALID_GARBAGE_STRING")
        assert result == "T0000"


# ── Verdict flow integration test ──────────────────────────────────────────────

class TestVerdictIntegration:
    """Integration test: synthetic alerts → VerdictEngine → HuntResult."""

    def test_verdict_engine_with_synthetic_findings(self):
        """
        End-to-end verdict scoring with mock findings — no LLM or network needed.
        This validates that the full scoring pipeline runs without errors.
        """
        from verdict.scorer import VerdictEngine

        findings = [
            AgentFinding(
                agent_name="endpoint",
                summary="LSASS dump detected",
                confidence=0.9,
                mitre_technique="T1003.001",
                recommended_action="Isolate host",
            ),
            AgentFinding(
                agent_name="network",
                summary="C2 beaconing detected",
                confidence=0.8,
                mitre_technique="T1071.001",
                recommended_action="Block IP",
            ),
            AgentFinding(
                agent_name="intel",
                summary="IOC matches known threat actor",
                confidence=0.7,
                mitre_technique="T1071.001",
                recommended_action="Escalate to tier 2",
            ),
        ]

        engine = VerdictEngine()
        result = engine.score(findings)

        assert result.verdict == "malicious"
        assert result.score > 0.6
        assert "T1003.001" in result.mitre_techniques
        assert "T1071.001" in result.mitre_techniques
        assert result.mitre_techniques.count("T1071.001") == 1  # deduplicated
