"""
shared/schemas.py — Single source of truth for all data models.

Every layer of the SOC system (collection, detection, agents, SOAR, UI)
imports from here. If a field name or type needs to change, change it once
here and every component updates automatically.

Why Pydantic?
    Pydantic v2 validates data at runtime — not just when you read the code,
    but when the program is actually running. If an API returns malformed JSON
    or an agent produces a bad confidence value, Pydantic raises a clear error
    immediately rather than letting corrupt data propagate silently through
    the pipeline.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

# pydantic v2 — field_validator replaces the v1 @validator decorator
from pydantic import BaseModel, field_validator


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------

class Alert(BaseModel):
    """
    A normalised security event produced by any collection source.

    Raw logs from Wazuh, Zeek, Suricata, OSQuery, or Velociraptor are all
    converted into this common shape before anything else touches them.
    This means agents, the detection engine, and the SIEM client only ever
    need to understand one data format.

    Fields:
        id          -- Unique identifier (UUID or tool-assigned ID).
        source      -- Which tool produced this alert.
        severity    -- Normalised severity level (validated to 4 known values).
        timestamp   -- When the event occurred (UTC).
        raw_log     -- The original unmodified log as a dict (for audit trail).
        summary     -- Human-readable description of what happened.
                       Capped at 500 chars to prevent LLM prompt injection.
        tags        -- MITRE ATT&CK technique IDs if already known
                       (e.g. ['T1003.001', 'T1021.002']).
    """

    id: str
    source: str        # 'wazuh' | 'osquery' | 'zeek' | 'suricata' | 'velociraptor'
    severity: str      # validated below: only 'low' | 'medium' | 'high' | 'critical'
    timestamp: datetime
    raw_log: dict
    summary: str
    tags: list[str] = []

    @field_validator("severity")
    @classmethod
    def severity_must_be_known(cls, v: str) -> str:
        """
        Reject any severity value that isn't one of the four known levels.

        Why: The verdict engine uses severity to weight findings. An unknown
        value like 'extreme' or 'critical2' would silently break the scoring
        logic. Better to fail loudly here at the data entry point.
        """
        allowed = {"low", "medium", "high", "critical"}
        if v not in allowed:
            raise ValueError(f"severity must be one of {allowed}, got '{v}'")
        return v

    @field_validator("summary")
    @classmethod
    def sanitise_summary(cls, v: str) -> str:
        """
        Strip newlines and cap length at 500 characters.

        Why (security): Attacker-controlled log data may contain newlines or
        very long strings designed to confuse LLM prompts (prompt injection).
        Newlines in particular can break the numbered-list format that
        build_alert_prompt() produces, causing the LLM to misread boundaries
        between alerts.
        """
        # Replace newlines and carriage returns with a space
        v = v.replace("\n", " ").replace("\r", " ")
        # Hard cap — anything beyond 500 chars is truncated
        return v[:500]


# ---------------------------------------------------------------------------
# IOC  (Indicator of Compromise)
# ---------------------------------------------------------------------------

class IOC(BaseModel):
    """
    A single suspicious artefact extracted from one or more alerts.

    IOCs are what the Threat Intel Agent looks up in MISP and OpenCTI to
    determine whether an IP, domain, or file hash is known-malicious.

    Fields:
        value       -- The actual indicator string (e.g. '192.168.1.10',
                       'evil.com', 'aabbcc...').
        type        -- Category of indicator.
        confidence  -- How confident we are this is truly malicious (0.0–1.0).
        source      -- Which system produced this IOC.
    """

    value: str
    type: str          # 'ip' | 'domain' | 'hash'
    confidence: float  # validated below: must be between 0.0 and 1.0
    source: str        # 'misp' | 'opencti' | 'agent'

    @field_validator("confidence")
    @classmethod
    def confidence_in_range(cls, v: float) -> float:
        """
        Enforce that confidence is a probability — between 0.0 and 1.0.

        Why: The verdict engine multiplies confidence by weights to produce a
        final score. A value of 1.5 would push the weighted average above 1.0,
        making the output nonsensical. Catch it here, not in the scorer.
        """
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"confidence must be between 0.0 and 1.0, got {v}")
        return round(v, 4)  # normalise to 4 decimal places


# ---------------------------------------------------------------------------
# AgentFinding
# ---------------------------------------------------------------------------

class AgentFinding(BaseModel):
    """
    The structured conclusion produced by one AI analyst agent after
    reasoning over a set of alerts.

    Each of the four agents (endpoint, network, identity, intel) produces
    exactly one AgentFinding per hunt. The VerdictEngine then combines all
    four using weighted averaging.

    Fields:
        agent_name          -- Which agent produced this finding.
        alert_id            -- The primary alert this finding is about
                               (optional — some findings are aggregate).
        summary             -- LLM-generated narrative explaining the finding.
        confidence          -- How certain the agent is (0.0–1.0).
        mitre_technique     -- The MITRE ATT&CK technique ID the agent matched.
        recommended_action  -- What the SOC analyst should do next.
        iocs                -- Suspicious indicators extracted from the alerts.
    """

    agent_name: str          # 'endpoint' | 'network' | 'identity' | 'intel'
    alert_id: Optional[str] = None
    summary: str
    confidence: float        # validated below
    mitre_technique: str     # e.g. 'T1003.001' — validated at agent layer
    recommended_action: str
    iocs: list[IOC] = []

    @field_validator("confidence")
    @classmethod
    def confidence_in_range(cls, v: float) -> float:
        """Same range enforcement as IOC.confidence — 0.0 to 1.0."""
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"confidence must be between 0.0 and 1.0, got {v}")
        return round(v, 4)

    @field_validator("summary")
    @classmethod
    def sanitise_summary(cls, v: str) -> str:
        """Strip newlines from LLM output before storing."""
        return v.replace("\n", " ").replace("\r", " ")[:1000]


# ---------------------------------------------------------------------------
# HuntResult
# ---------------------------------------------------------------------------

class HuntResult(BaseModel):
    """
    The final output of a complete threat hunt.

    Produced by the VerdictEngine after all four agents have run and the
    Intel Agent has enriched the IOCs. This is what gets stored in the
    database, published to Redis, and displayed on the Streamlit dashboard.

    Fields:
        hunt_id         -- Unique identifier for this hunt run (UUID).
        findings        -- All AgentFindings from this hunt (up to 4).
        verdict         -- Final classification: 'benign', 'suspicious',
                           or 'malicious'.
        score           -- Weighted average confidence across all agents
                           (0.0–1.0). Thresholds: <0.3 benign, 0.3-0.6
                           suspicious, >0.6 malicious.
        timestamp       -- When the hunt completed (UTC).
        mitre_techniques -- Deduplicated list of all MITRE techniques detected
                           across all agent findings.
    """

    hunt_id: str
    findings: list[AgentFinding]
    verdict: str           # 'benign' | 'suspicious' | 'malicious'
    score: float           # 0.0 – 1.0
    timestamp: datetime
    mitre_techniques: list[str]
    case_id: str | None = None  # IRIS case ID when auto-created for suspicious/malicious hunts

    @field_validator("verdict")
    @classmethod
    def verdict_must_be_known(cls, v: str) -> str:
        """Reject unknown verdict strings to keep the dashboard colour logic clean."""
        allowed = {"benign", "suspicious", "malicious"}
        if v not in allowed:
            raise ValueError(f"verdict must be one of {allowed}, got '{v}'")
        return v

    @field_validator("score")
    @classmethod
    def score_in_range(cls, v: float) -> float:
        """Final score must be a valid probability."""
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"score must be between 0.0 and 1.0, got {v}")
        return round(v, 3)
