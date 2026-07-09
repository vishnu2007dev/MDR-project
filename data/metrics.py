# sruthi and vishnu
from __future__ import annotations
from datetime import datetime, timezone
from typing import Optional
from loguru import logger
from sqlalchemy import Column, String, Float, Boolean, Integer, DateTime, create_engine
from sqlalchemy.orm import DeclarativeBase, Session
from shared.config import settings
from shared.schemas import HuntResult, AgentFinding
class Base(DeclarativeBase):
    pass
class MetricRecord(Base):
    __tablename__ = "metric_records"
    hunt_id           = Column(String, primary_key=True)
    timestamp         = Column(DateTime, nullable=False)
    false_positive    = Column(Boolean, default=False)
    agents_agreed     = Column(Boolean, nullable=False)
    avg_confidence    = Column(Float,  nullable=False)
    debate_triggered  = Column(Boolean, default=False)
    hunt_duration_s   = Column(Float,  default=0.0)
class MetricsDB:
    def __init__(self) -> None:
        self._engine = create_engine(settings.db_url, echo=False)
        Base.metadata.create_all(self._engine)
        logger.debug("MetricsDB ready — metric_records table ensured")
    def record(
        self,
        result: HuntResult,
        duration_s: float = 0.0,
        debate_triggered: bool = False,
        scenario: str = "",
        expected_verdict: Optional[str] = None,
    ) -> bool:
        try:
            confidences = [
                f.confidence for f in result.findings
            ]
            avg_conf = round(sum(confidences) / len(confidences), 3) if confidences else 0.0
            spread = (max(confidences) - min(confidences)) if len(confidences) >= 2 else 0.0
            agents_agreed = spread <= 0.3
            detection_correct: Optional[bool] = None
            if expected_verdict:
                detection_correct = (result.verdict == expected_verdict)
            false_positive = (
                result.verdict == "malicious" and expected_verdict == "benign"
            ) if expected_verdict else False
            record = MetricRecord(
                hunt_id=result.hunt_id,
                timestamp=result.timestamp,
                verdict=result.verdict,
                score=result.score,
                detection_correct=detection_correct,
                false_positive=false_positive,
                agents_agreed=agents_agreed,
                avg_confidence=avg_conf,
                debate_triggered=debate_triggered,
                hunt_duration_s=round(duration_s, 1),
                mitre_count=len(result.mitre_techniques),
                reasoning_quality=0,
                scenario=scenario,
            )
            with Session(self._engine) as session:
                session.commit()
            logger.info(
                f"MetricsDB: recorded hunt {result.hunt_id[:8]} "
                f"verdict={result.verdict} score={result.score} "
                f"duration={duration_s:.0f}s"
            )
            return True
        except Exception as exc:
            logger.error(f"MetricsDB.record failed for hunt {result.hunt_id[:8]}: {exc}")
            return False
    def get_summary(self) -> dict:
        try:
            with Session(self._engine) as session:
                rows = session.query(MetricRecord).all()
            if not rows:
                return _empty_summary()
            total = len(rows)
            verdicts = [r.verdict for r in rows]
            scored = [r for r in rows if r.detection_correct is not None]
            return {
                "total_hunts":        total,
                "malicious_count":    verdicts.count("malicious"),
                "suspicious_count":   verdicts.count("suspicious"),
                "benign_count":       verdicts.count("benign"),
                "avg_score":          round(sum(r.score for r in rows) / total, 3),
                "avg_duration_s":     round(sum(r.hunt_duration_s for r in rows) / total, 1),
                "detection_accuracy": round(
                    sum(1 for r in scored if r.detection_correct) / len(scored), 3
                ) if scored else None,
                "false_positive_rate": round(
                    sum(1 for r in rows if r.false_positive) / total, 3
                ),
                "debate_rate": round(
                    sum(1 for r in rows if r.debate_triggered) / total, 3
                ),
                "avg_confidence": round(
                    sum(r.avg_confidence for r in rows) / total, 3
                ),
            }
        except Exception as exc:
            logger.error(f"MetricsDB.get_summary failed: {exc}")
            return _empty_summary()
    def get_recent(self, n: int = 20) -> list[dict]:
        try:
            with Session(self._engine) as session:
                rows = (
                    session.query(MetricRecord)
                    .order_by(MetricRecord.timestamp.desc())
                    .limit(n)
                    .all()
                )
            return [_row_to_dict(r) for r in rows]
        except Exception as exc:
            logger.error(f"MetricsDB.get_recent failed: {exc}")
            return []
    def update_reasoning_quality(self, hunt_id: str, score: int) -> bool:
        if not 1 <= score <= 5:
            logger.warning(f"Invalid reasoning quality score {score} — must be 1-5")
            return False
        try:
            with Session(self._engine) as session:
                row = session.get(MetricRecord, hunt_id)
                if row:
                    row.reasoning_quality = score
                    session.commit()
                    return True
            return False
        except Exception as exc:
            logger.error(f"MetricsDB.update_reasoning_quality failed: {exc}")
            return False
def _empty_summary() -> dict:
    return {
        "total_hunts": 0, "malicious_count": 0, "suspicious_count": 0,
        "benign_count": 0, "avg_score": 0.0, "avg_duration_s": 0.0,
        "detection_accuracy": None, "false_positive_rate": 0.0,
        "debate_rate": 0.0, "avg_confidence": 0.0,
    }
def _row_to_dict(row: MetricRecord) -> dict:
    return {
        "hunt_id":           row.hunt_id[:8],
        "timestamp":         row.timestamp.isoformat() if row.timestamp else "",
        "verdict":           row.verdict,
        "score":             row.score,
        "avg_confidence":    row.avg_confidence,
        "detection_correct": row.detection_correct,
        "debate_triggered":  row.debate_triggered,
        "duration_s":        row.hunt_duration_s,
        "mitre_count":       row.mitre_count,
        "reasoning_quality": row.reasoning_quality,
        "scenario":          row.scenario,
    }
metrics_db = MetricsDB()
