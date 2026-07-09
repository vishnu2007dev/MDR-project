# sruthi and vishnu
import json
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import (
    Column, DateTime, Float, Integer, String, Text,
    create_engine, desc,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from loguru import logger
from shared.config import settings
from shared.schemas import AgentFinding, HuntResult, IOC
class Base(DeclarativeBase):
    pass
class HuntRecord(Base):
    __tablename__ = "hunts"
    id          = Column(Integer, primary_key=True, autoincrement=True)
    hunt_id     = Column(String(36), unique=True, nullable=False, index=True)
    verdict     = Column(String(20), nullable=False, index=True)
    score       = Column(Float, nullable=False)
    timestamp   = Column(DateTime, nullable=False, index=True)
    mitre_techniques = Column(Text, nullable=False, default="")
    findings_json    = Column(Text, nullable=False, default="[]")
class MetricRecord(Base):
    __tablename__ = "metrics"
    id       = Column(Integer, primary_key=True, autoincrement=True)
    hunt_id  = Column(String(36), nullable=False, index=True)
    value    = Column(Float, nullable=False)
    recorded = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
class DBClient:
    def __init__(self) -> None:
        connect_args = {}
        if settings.db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
        self._engine = create_engine(
            settings.db_url,
            connect_args=connect_args,
            echo=False,
        )
        Base.metadata.create_all(self._engine)
        self._SessionLocal = sessionmaker(bind=self._engine)
        logger.info(f"DBClient initialised — db_url={settings.db_url}")
    def _get_session(self) -> Session:
        return self._SessionLocal()
    def save_hunt(self, result: HuntResult) -> None:
        try:
            findings_list = []
            for f in result.findings:
                fd = f.model_dump()
                findings_list.append(fd)
            record = HuntRecord(
                hunt_id=result.hunt_id,
                verdict=result.verdict,
                score=result.score,
                timestamp=result.timestamp,
                mitre_techniques=",".join(result.mitre_techniques),
                findings_json=json.dumps(findings_list, default=str),
            )
            with self._get_session() as session:
                session.add(record)
                session.commit()
            logger.info(f"Hunt saved — hunt_id={result.hunt_id} verdict={result.verdict}")
        except Exception as exc:
            logger.error(f"Failed to save hunt {result.hunt_id}: {exc}")
            raise
    def save_metric(self, hunt_id: str, name: str, value: float) -> None:
        try:
            record = MetricRecord(hunt_id=hunt_id, name=name, value=value)
            with self._get_session() as session:
                session.add(record)
                session.commit()
            logger.debug(f"Metric saved — hunt_id={hunt_id} {name}={value}")
        except Exception as exc:
            logger.error(f"Failed to save metric for hunt {hunt_id}: {exc}")
            raise
    def list_hunts(self, limit: int = 50) -> list[HuntResult]:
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
    def _record_to_result(self, record: HuntRecord) -> HuntResult:
        findings_data = json.loads(record.findings_json)
        findings = [AgentFinding(**fd) for fd in findings_data]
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
