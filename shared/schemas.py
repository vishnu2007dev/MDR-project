# sruthi and vishnu
from __future__ import annotations
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, field_validator
class Alert(BaseModel):
    id: str
    timestamp: datetime
    raw_log: dict
    summary: str
    tags: list[str] = []
    @field_validator("severity")
    @classmethod
    def severity_must_be_known(cls, v: str) -> str:
        allowed = {"low", "medium", "high", "critical"}
        if v not in allowed:
            raise ValueError(f"severity must be one of {allowed}, got '{v}'")
        return v
    @field_validator("summary")
    @classmethod
    def sanitise_summary(cls, v: str) -> str:
        v = v.replace("\n", " ").replace("\r", " ")
        return v[:500]
class IOC(BaseModel):
    value: str
    @field_validator("confidence")
    @classmethod
    def confidence_in_range(cls, v: float) -> float:
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"confidence must be between 0.0 and 1.0, got {v}")
class AgentFinding(BaseModel):
    alert_id: Optional[str] = None
    summary: str
    recommended_action: str
    iocs: list[IOC] = []
    @field_validator("confidence")
    @classmethod
    def confidence_in_range(cls, v: float) -> float:
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"confidence must be between 0.0 and 1.0, got {v}")
        return round(v, 4)
    @field_validator("summary")
    @classmethod
    def sanitise_summary(cls, v: str) -> str:
        return v.replace("\n", " ").replace("\r", " ")[:1000]
class HuntResult(BaseModel):
    hunt_id: str
    findings: list[AgentFinding]
    timestamp: datetime
    mitre_techniques: list[str]
    @field_validator("verdict")
    @classmethod
    def verdict_must_be_known(cls, v: str) -> str:
        allowed = {"benign", "suspicious", "malicious"}
        if v not in allowed:
            raise ValueError(f"verdict must be one of {allowed}, got '{v}'")
        return v
    @field_validator("score")
    @classmethod
    def score_in_range(cls, v: float) -> float:
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"score must be between 0.0 and 1.0, got {v}")
        return round(v, 3)
