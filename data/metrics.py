"""
data/metrics.py — Hunt evaluation metrics recorder.

After every hunt completes, the coordinator calls record_hunt_metrics()
to persist quality measurements to the SQLite database. These metrics
are what you present in your evaluation report and on the Streamlit
metrics dashboard.

Why track metrics separately from HuntResult?
  - HuntResult is the operational output (what to do about a threat)
  - Metrics are the evaluation output (how well is the system working?)
  - Keeping them separate means the coordinator logic stays clean

Metrics tracked per hunt:
  detection_correct   Did the verdict match the expected outcome?
                      Set automatically for synthetic scenarios
                      (we know credential_abuse should → malicious).
  false_positive      Was a benign alert classified as malicious?
  agents_agreed       Were all agent confidence scores within 0.3 of each other?
  avg_confidence      Mean confidence across all four agent findings.
  debate_triggered    Did AutoGen debate fire in this hunt?
  hunt_duration_s     Wall-clock seconds from hunt start to HuntResult.
  reasoning_quality   Manual score 1-5 (default 0 = not yet scored).
                      Filled in via the Streamlit dashboard's review UI.

Data flow:
  HuntCoordinator.run_hunt() → record_hunt_metrics() → SQLite DB
  Streamlit metrics page → DBClient.get_metrics() → Plotly charts
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from loguru import logger
from sqlalchemy import Column, String, Float, Boolean, Integer, DateTime, create_engine
from sqlalchemy.orm import DeclarativeBase, Session

from shared.config import settings
from shared.schemas import HuntResult, AgentFinding


# ── SQLAlchemy ORM setup ───────────────────────────────────────────────────────

class Base(DeclarativeBase):
    pass


class MetricRecord(Base):
    """
    SQLAlchemy ORM model for a single hunt's evaluation metrics.

    One row per hunt. Stored in the same SQLite database as hunt results
    (settings.db_url) in a separate table called 'metric_records'.
    """
    __tablename__ = "metric_records"

    hunt_id           = Column(String, primary_key=True)
    timestamp         = Column(DateTime, nullable=False)
    verdict           = Column(String, nullable=False)       # benign/suspicious/malicious
    score             = Column(Float,  nullable=False)       # 0.0–1.0
    detection_correct = Column(Boolean, nullable=True)       # None = unknown
    false_positive    = Column(Boolean, default=False)
    agents_agreed     = Column(Boolean, nullable=False)
    avg_confidence    = Column(Float,  nullable=False)
    debate_triggered  = Column(Boolean, default=False)
    hunt_duration_s   = Column(Float,  default=0.0)
    mitre_count       = Column(Integer, default=0)           # unique techniques found
    reasoning_quality = Column(Integer, default=0)           # 0=unscored, 1-5=scored
    scenario          = Column(String, default="")           # 'credential_abuse' etc.
    notes             = Column(String, default="")           # free-text analyst notes


class MetricsDB:
    """
    Handles writing and reading MetricRecord rows from the SQLite database.

    Usage:
        db = MetricsDB()
        db.record(result, duration_s=45.2, debate_triggered=False)
        summary = db.get_summary()
    """

    def __init__(self) -> None:
        """
        Create the SQLAlchemy engine and ensure the metric_records table exists.
        Uses the same DB_URL as the rest of the application (sqlite:///soc_hunts.db).
        """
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
        """
        Persist metrics for a completed hunt to the database.

        Args:
            result:           The completed HuntResult.
            duration_s:       How long the hunt took in seconds.
            debate_triggered: Whether AutoGen debate fired.
            scenario:         Synthetic scenario name if applicable
                              (e.g. 'credential_abuse').
            expected_verdict: If known (synthetic data), what the correct
                              verdict should be. Used to compute detection_correct.

        Returns:
            True if written successfully, False on database error.
        """
        try:
            confidences = [
                f.confidence for f in result.findings
                if f.confidence > 0.15   # exclude fallback findings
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
                session.merge(record)   # merge handles duplicate hunt_id gracefully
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
        """
        Return aggregate statistics across all recorded hunts.

        Used by the Streamlit metrics page to populate summary cards.

        Returns:
            Dict with keys: total_hunts, malicious_count, suspicious_count,
            benign_count, avg_score, avg_duration_s, detection_accuracy,
            false_positive_rate, debate_rate.
        """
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
        """
        Return the N most recent metric records as plain dicts.

        Used by the Streamlit cases page to render the hunt history table.

        Args:
            n: Maximum number of rows to return.

        Returns:
            List of dicts, newest first.
        """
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
        """
        Set the manual reasoning quality score for a hunt (1–5).

        Called from the Streamlit dashboard when an analyst reviews a hunt
        and rates the quality of the agents' reasoning.

        Args:
            hunt_id: The hunt to update.
            score:   Integer 1 (poor) to 5 (excellent).

        Returns:
            True if updated, False on error.
        """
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


# ── Helpers ───────────────────────────────────────────────────────────────────

def _empty_summary() -> dict:
    """Return a zero-filled summary dict when the database is empty."""
    return {
        "total_hunts": 0, "malicious_count": 0, "suspicious_count": 0,
        "benign_count": 0, "avg_score": 0.0, "avg_duration_s": 0.0,
        "detection_accuracy": None, "false_positive_rate": 0.0,
        "debate_rate": 0.0, "avg_confidence": 0.0,
    }


def _row_to_dict(row: MetricRecord) -> dict:
    """Convert a MetricRecord ORM row to a plain dict for the UI layer."""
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


# ── Module-level singleton ─────────────────────────────────────────────────────
metrics_db = MetricsDB()
