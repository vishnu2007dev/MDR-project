"""
tests/test_schemas.py — Unit tests for shared/schemas.py Pydantic models.

Tests:
  - All four models can be instantiated with valid data
  - Severity validator rejects invalid values
  - Confidence validator enforces 0.0-1.0 range
  - Optional fields have correct defaults
"""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from shared.schemas import Alert, IOC, AgentFinding, HuntResult


# ── Alert ──────────────────────────────────────────────────────────────────────

class TestAlert:
    def _valid_alert(self, **kwargs) -> dict:
        base = dict(
            id="test-001",
            source="wazuh",
            severity="high",
            timestamp=datetime.now(timezone.utc),
            raw_log={"rule": {"level": 12}},
            summary="Test alert — suspicious activity detected",
        )
        base.update(kwargs)
        return base

    def test_valid_alert_instantiation(self):
        alert = Alert(**self._valid_alert())
        assert alert.id == "test-001"
        assert alert.source == "wazuh"
        assert alert.severity == "high"
        assert alert.tags == []   # default

    def test_alert_with_tags(self):
        alert = Alert(**self._valid_alert(tags=["T1003.001", "T1078"]))
        assert "T1003.001" in alert.tags

    def test_severity_low(self):
        alert = Alert(**self._valid_alert(severity="low"))
        assert alert.severity == "low"

    def test_severity_critical(self):
        alert = Alert(**self._valid_alert(severity="critical"))
        assert alert.severity == "critical"

    def test_invalid_severity_raises(self):
        with pytest.raises(ValidationError):
            Alert(**self._valid_alert(severity="extreme"))

    def test_invalid_severity_unknown_raises(self):
        with pytest.raises(ValidationError):
            Alert(**self._valid_alert(severity="urgent"))

    def test_alert_sources(self):
        for source in ("wazuh", "zeek", "suricata", "osquery"):
            alert = Alert(**self._valid_alert(source=source))
            assert alert.source == source


# ── IOC ────────────────────────────────────────────────────────────────────────

class TestIOC:
    def test_valid_ip_ioc(self):
        ioc = IOC(value="185.220.101.47", type="ip", confidence=0.9, source="misp")
        assert ioc.value == "185.220.101.47"
        assert ioc.type == "ip"
        assert ioc.confidence == 0.9

    def test_valid_domain_ioc(self):
        ioc = IOC(value="evil.c2.net", type="domain", confidence=0.7, source="opencti")
        assert ioc.type == "domain"

    def test_valid_hash_ioc(self):
        ioc = IOC(
            value="d41d8cd98f00b204e9800998ecf8427e",
            type="hash",
            confidence=1.0,
            source="agent",
        )
        assert ioc.type == "hash"

    def test_confidence_boundary_zero(self):
        ioc = IOC(value="1.2.3.4", type="ip", confidence=0.0, source="agent")
        assert ioc.confidence == 0.0

    def test_confidence_boundary_one(self):
        ioc = IOC(value="1.2.3.4", type="ip", confidence=1.0, source="agent")
        assert ioc.confidence == 1.0


# ── AgentFinding ───────────────────────────────────────────────────────────────

class TestAgentFinding:
    def _valid_finding(self, **kwargs) -> dict:
        base = dict(
            agent_name="endpoint",
            summary="LSASS memory was accessed by mimikatz.exe",
            confidence=0.85,
            mitre_technique="T1003.001",
            recommended_action="Isolate the host and run EDR investigation",
        )
        base.update(kwargs)
        return base

    def test_valid_finding(self):
        finding = AgentFinding(**self._valid_finding())
        assert finding.agent_name == "endpoint"
        assert finding.confidence == 0.85
        assert finding.iocs == []   # default

    def test_confidence_too_high_raises(self):
        with pytest.raises(ValidationError):
            AgentFinding(**self._valid_finding(confidence=1.5))

    def test_confidence_negative_raises(self):
        with pytest.raises(ValidationError):
            AgentFinding(**self._valid_finding(confidence=-0.1))

    def test_finding_with_iocs(self):
        ioc = IOC(value="185.220.101.47", type="ip", confidence=0.9, source="agent")
        finding = AgentFinding(**self._valid_finding(iocs=[ioc]))
        assert len(finding.iocs) == 1
        assert finding.iocs[0].value == "185.220.101.47"

    def test_optional_alert_id_defaults_none(self):
        finding = AgentFinding(**self._valid_finding())
        assert finding.alert_id is None


# ── HuntResult ─────────────────────────────────────────────────────────────────

class TestHuntResult:
    def test_valid_hunt_result(self):
        finding = AgentFinding(
            agent_name="endpoint",
            summary="Suspicious LSASS access",
            confidence=0.9,
            mitre_technique="T1003.001",
            recommended_action="Isolate host",
        )
        result = HuntResult(
            hunt_id="test-hunt-001",
            findings=[finding],
            verdict="malicious",
            score=0.9,
            timestamp=datetime.now(timezone.utc),
            mitre_techniques=["T1003.001"],
        )
        assert result.verdict == "malicious"
        assert result.score == 0.9
        assert len(result.findings) == 1

    def test_hunt_result_benign(self):
        result = HuntResult(
            hunt_id="test-hunt-002",
            findings=[],
            verdict="benign",
            score=0.1,
            timestamp=datetime.now(timezone.utc),
            mitre_techniques=[],
        )
        assert result.verdict == "benign"
        assert result.mitre_techniques == []
