# sruthi and vishnu
from __future__ import annotations
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Iterator, Optional
from loguru import logger
from shared.schemas import Alert
_PRIORITY_MAP = {
    1: "critical",
    2: "high",
    3: "medium",
}
_CATEGORY_TO_MITRE = {
    "trojan activity":         "T1071.001",
    "malware-cnc":             "T1071.001",
    "command and control":     "T1071.001",
    "network trojan":          "T1219",
    "potentially bad traffic": "T1071.001",
    "policy violation":        "T1048",
    "attempted-user":          "T1078",
    "attempted-admin":         "T1078.003",
    "exploit":                 "T1203",
    "shellcode detect":        "T1055",
    "web application attack":  "T1190",
    "dns":                     "T1071.004",
}
class SuricataParser:
    def tail_eve(self, path: str, poll_interval: float = 0.5) -> Iterator[Alert]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                while True:
                    line = f.readline()
                    if line:
                        alert = self._parse_line(line.strip())
                        if alert:
                            yield alert
                    else:
                        time.sleep(poll_interval)
        except OSError as exc:
            logger.error(f"SuricataParser.tail_eve: cannot open {path}: {exc}")
    def parse_file(self, path: str) -> list[Alert]:
        alerts: list[Alert] = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    alert = self._parse_line(line.strip())
                    if alert:
                        alerts.append(alert)
        except OSError as exc:
            logger.error(f"SuricataParser.parse_file: cannot open {path}: {exc}")
        logger.info(f"SuricataParser: {path} → {len(alerts)} alert events")
        return alerts
    def _parse_line(self, line: str) -> Optional[Alert]:
        if not line or not line.startswith("{"):
            return None
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return None
        if event.get("event_type") != "alert":
            return None
        return self._normalise(event)
    def _normalise(self, event: dict) -> Alert:
        alert_data = event.get("alert", {})
        signature  = alert_data.get("signature", "Unknown Suricata rule")
        category   = alert_data.get("category", "").lower()
        priority   = int(alert_data.get("severity", 3))
        src_ip   = event.get("src_ip", "unknown")
        dest_ip  = event.get("dest_ip", "unknown")
        dest_port = event.get("dest_port", "?")
        proto    = event.get("proto", "?")
        severity = self._map_severity(priority)
        summary = (
            f"Suricata [{category or 'alert'}] {src_ip} → {dest_ip}:{dest_port}/{proto}: "
            f"{signature}"
        )[:500]
        mitre_tag = _CATEGORY_TO_MITRE.get(category, "")
        tags = [mitre_tag] if mitre_tag else []
        ts_str = event.get("timestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            ts = datetime.now(timezone.utc)
        return Alert(
            id=str(uuid.uuid4()),
            source="suricata",
            severity=severity,
            timestamp=ts,
            raw_log=event,
            summary=summary,
            tags=tags,
        )
    @staticmethod
    def _map_severity(priority: int) -> str:
        return _PRIORITY_MAP.get(priority, "low")
