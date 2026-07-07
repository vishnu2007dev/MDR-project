"""
data/db.py — Structured storage for hunt results and metrics.

Persists HuntResult objects so the dashboard's Cases page can show
historical hunts. Also stores per-hunt evaluation metrics (detection
accuracy, false positive rate, reasoning quality) for the Metrics page.

Why SQLAlchemy?
    It abstracts over database engines — the same code works with SQLite
    during development and PostgreSQL in production. Change DB_URL in .env
    and nothing else needs to change. SQLAlchemy also handles connection
    pooling, transaction management, and SQL injection prevention
    automatically (parameterised queries, never string formatting).

Why SQLite for development?
    SQLite is a file-based database — no server to install or run. The
    entire database is one file (soc_hunts.db). Fast, zero-config, and
    perfect for a single-user development environment.

Data path:
    VerdictEngine.score() → HuntResult → DBClient.save_hunt()
    DBClient.list_hunts() → Cases page in Streamlit
    DBClient.save_metric() → Metrics page in Streamlit
"""

import json
from datetime import datetime, timezone
from typing import Optional

# SQLAlchemy ORM — maps Python classes to database tables
from sqlalchemy import (
    Column, DateTime, Float, Integer, String, Text,
    create_engine, desc,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from loguru import logger

from shared.config import settings
from shared.schemas import AgentFinding, HuntResult, IOC


# ── ORM Base ──────────────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    """SQLAlchemy declarative base — all table models inherit from this."""
    pass


# ── Table: hunts ──────────────────────────────────────────────────────────────

class HuntRecord(Base):
    """
    Database table for storing completed hunt results.

    We store the full findings list as JSON text (serialised) because
    SQLite doesn't support native JSON columns. On PostgreSQL you'd use
    JSONB for better query performance on the findings content.
    """

    __tablename__ = "hunts"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    hunt_id     = Column(String(36), unique=True, nullable=False, index=True)
    verdict     = Column(String(20), nullable=False, index=True)
    score       = Column(Float, nullable=False)
    timestamp   = Column(DateTime, nullable=False, index=True)
    # Store MITRE techniques as comma-separated string (e.g. "T1003.001,T1021.002")
    mitre_techniques = Column(Text, nullable=False, default="")
    # Store full findings list as JSON text for complete audit trail
    findings_json    = Column(Text, nullable=False, default="[]")


# ── Table: metrics ────────────────────────────────────────────────────────────

class MetricRecord(Base):
    """
    Database table for evaluation metrics per hunt.

    Tracks detection accuracy, false positive rate, and reasoning quality
    so the Metrics page can plot performance trends over time.
    """

    __tablename__ = "metrics"

    id       = Column(Integer, primary_key=True, autoincrement=True)
    hunt_id  = Column(String(36), nullable=False, index=True)
    name     = Column(String(100), nullable=False)  # e.g. 'detection_accuracy'
    value    = Column(Float, nullable=False)
    recorded = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


# ── DBClient ──────────────────────────────────────────────────────────────────

class DBClient:
    """
    Interface for all database operations.

    All reads and writes go through this class — no other module touches
    the database directly. This makes it easy to swap the backend (e.g.
    from SQLite to PostgreSQL) by only changing this file.

    Usage:
        db = DBClient()
        db.save_hunt(result)
        hunts = db.list_hunts(limit=50)
    """

    def __init__(self) -> None:
        """
        Create the database engine and ensure all tables exist.

        connect_args={"check_same_thread": False} is required for SQLite
        when multiple threads access the database — which happens when
        LangGraph agents run in parallel and all try to save findings.
        For PostgreSQL this argument is ignored.
        """
        connect_args = {}
        # SQLite requires this flag for multi-threaded access
        if settings.db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False

        # echo=False: don't print every SQL statement to the terminal.
        # Set to True temporarily if you want to debug database queries.
        self._engine = create_engine(
            settings.db_url,
            connect_args=connect_args,
            echo=False,
        )

        # Create all tables defined above if they don't exist yet.
        # Safe to call on every startup — does nothing if tables already exist.
        Base.metadata.create_all(self._engine)

        # Session factory — each database operation gets its own session
        # (connection) which is closed when the operation completes.
        self._SessionLocal = sessionmaker(bind=self._engine)
        logger.info(f"DBClient initialised — db_url={settings.db_url}")

    def _get_session(self) -> Session:
        """Create and return a new database session."""
        return self._SessionLocal()

    # ── Write operations ──────────────────────────────────────────────────────

    def save_hunt(self, result: HuntResult) -> None:
        """
        Persist a completed HuntResult to the database.

        Serialises findings to JSON text because SQLite has no native JSON
        column type. The IOC list inside each finding is also serialised.

        Args:
            result: The completed HuntResult from VerdictEngine.score().

        Raises:
            Exception: Logged and re-raised if the database write fails.
        """
        try:
            # Convert each AgentFinding to a plain dict for JSON serialisation.
            # model_dump() is the Pydantic v2 method (replaces .dict() in v1).
            findings_list = []
            for f in result.findings:
                fd = f.model_dump()
                # datetime objects inside findings need string conversion
                findings_list.append(fd)

            record = HuntRecord(
                hunt_id=result.hunt_id,
                verdict=result.verdict,
                score=result.score,
                timestamp=result.timestamp,
                mitre_techniques=",".join(result.mitre_techniques),
                # json.dumps converts the list of dicts to a JSON string
                findings_json=json.dumps(findings_list, default=str),
            )

            with self._get_session() as session:
                session.add(record)
                # commit() writes the transaction to disk
                session.commit()

            logger.info(f"Hunt saved — hunt_id={result.hunt_id} verdict={result.verdict}")

        except Exception as exc:
            # Log the error with context then re-raise so the caller knows it failed.
            # Never swallow exceptions silently in a security system.
            logger.error(f"Failed to save hunt {result.hunt_id}: {exc}")
            raise

    def save_metric(self, hunt_id: str, name: str, value: float) -> None:
        """
        Record a single evaluation metric for a hunt.

        Args:
            hunt_id: Which hunt this metric belongs to.
            name:    Metric name (e.g. 'detection_accuracy', 'false_positive_rate').
            value:   Numeric metric value (typically 0.0–1.0).
        """
        try:
            record = MetricRecord(hunt_id=hunt_id, name=name, value=value)
            with self._get_session() as session:
                session.add(record)
                session.commit()
            logger.debug(f"Metric saved — hunt_id={hunt_id} {name}={value}")

        except Exception as exc:
            logger.error(f"Failed to save metric for hunt {hunt_id}: {exc}")
            raise

    # ── Read operations ───────────────────────────────────────────────────────

    def list_hunts(self, limit: int = 50) -> list[HuntResult]:
        """
        Return the most recent hunt results, newest first.

        Args:
            limit: Maximum number of results to return.

        Returns:
            List of HuntResult objects reconstructed from the database.
        """
        try:
            with self._get_session() as session:
                records = (
                    session.query(HuntRecord)
                    .order_by(desc(HuntRecord.timestamp))
                    .limit(limit)
                    .all()
                )
            return [self._record_to_result(r) for r in records]

        except Exception as exc:
            logger.error(f"Failed to list hunts: {exc}")
            raise

    def get_hunt(self, hunt_id: str) -> Optional[HuntResult]:
        """
        Retrieve a single hunt result by its ID.

        Args:
            hunt_id: The UUID of the hunt to retrieve.

        Returns:
            HuntResult if found, None otherwise.
        """
        try:
            with self._get_session() as session:
                record = (
                    session.query(HuntRecord)
                    .filter(HuntRecord.hunt_id == hunt_id)
                    .first()
                )
            if record is None:
                return None
            return self._record_to_result(record)

        except Exception as exc:
            logger.error(f"Failed to get hunt {hunt_id}: {exc}")
            raise

    def get_metrics(self, hunt_id: str) -> list[dict]:
        """
        Return all metrics recorded for a specific hunt.

        Args:
            hunt_id: The UUID of the hunt.

        Returns:
            List of dicts with keys: name, value, recorded.
        """
        try:
            with self._get_session() as session:
                records = (
                    session.query(MetricRecord)
                    .filter(MetricRecord.hunt_id == hunt_id)
                    .all()
                )
            return [
                {"name": r.name, "value": r.value, "recorded": r.recorded}
                for r in records
            ]

        except Exception as exc:
            logger.error(f"Failed to get metrics for hunt {hunt_id}: {exc}")
            raise

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _record_to_result(self, record: HuntRecord) -> HuntResult:
        """
        Reconstruct a HuntResult Pydantic model from a database record.

        Deserialises the JSON findings string back into AgentFinding objects.
        Pydantic validates the reconstructed data — if the DB somehow has
        corrupt data, this will raise a ValidationError rather than silently
        returning bad objects.
        """
        # Parse the JSON string back into a list of dicts
        findings_data = json.loads(record.findings_json)

        # Reconstruct each AgentFinding — Pydantic validates each one
        findings = [AgentFinding(**fd) for fd in findings_data]

        # Split the comma-separated MITRE techniques string back into a list
        techniques = (
            record.mitre_techniques.split(",")
            if record.mitre_techniques
            else []
        )

        return HuntResult(
            hunt_id=record.hunt_id,
            findings=findings,
            verdict=record.verdict,
            score=record.score,
            timestamp=record.timestamp,
            mitre_techniques=techniques,
        )
