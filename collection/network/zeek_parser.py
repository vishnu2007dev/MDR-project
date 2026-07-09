# sruthi and vishnu
from __future__ import annotations
import json
import math
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Iterator, Optional
from loguru import logger
from shared.schemas import Alert
_SUSPICIOUS_USER_AGENTS = {
    "curl", "wget", "python-requests", "python-urllib",
    "go-http-client", "powershell", "libwww-perl",
    "masscan", "nmap scripting engine", "zgrab",
}
def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )
class ZeekParser:
    def tail(self, log_file: str, poll_interval: float = 0.5) -> Iterator[dict]:
        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                while True:
                    line = f.readline()
                    if line:
                        line = line.strip()
                            try:
                                yield json.loads(line)
                            except json.JSONDecodeError:
                                pass
                    else:
                        time.sleep(poll_interval)
        except OSError as exc:
            logger.error(f"ZeekParser.tail: cannot open {log_file}: {exc}")
    def parse_file(self, log_type: str, path: str) -> list[Alert]:
        parser_map = {
            "conn": self.parse_conn,
            "dns":  self.parse_dns,
            "http": self.parse_http,
        }
        parse_fn = parser_map.get(log_type)
        if not parse_fn:
            logger.warning(f"ZeekParser: unknown log_type '{log_type}'")
            return []
        alerts: list[Alert] = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        row = json.loads(line)
                        alert = parse_fn(row)
                        if alert:
                            alerts.append(alert)
                    except (json.JSONDecodeError, Exception) as exc:
                        logger.debug(f"ZeekParser: skipping malformed line: {exc}")
        except OSError as exc:
            logger.error(f"ZeekParser.parse_file: cannot open {path}: {exc}")
        logger.info(f"ZeekParser: {path} → {len(alerts)} suspicious alerts")
        return alerts
    def parse_conn(self, row: dict) -> Optional[Alert]:
        duration = float(row.get("duration", 0) or 0)
        orig_bytes = int(row.get("orig_bytes", 0) or 0)
        resp_bytes = int(row.get("resp_bytes", 0) or 0)
        total_bytes = orig_bytes + resp_bytes
        reasons: list[str] = []
        if duration > _CONN_DURATION_SUSPICIOUS_S:
            reasons.append(f"long duration {duration:.0f}s")
        if total_bytes > _CONN_BYTES_SUSPICIOUS:
            reasons.append(f"large transfer {total_bytes // 1_000_000}MB")
        if not reasons:
            return None
        src_ip = row.get("id.orig_h", "unknown")
        dst_ip = row.get("id.resp_h", "unknown")
        dst_port = row.get("id.resp_p", "?")
        proto = row.get("proto", "?")
        summary = (
            f"Suspicious {proto} connection {src_ip} → {dst_ip}:{dst_port}: "
            f"{', '.join(reasons)}"
        )
        return _make_alert(
            summary=summary,
            severity="high" if total_bytes > _CONN_BYTES_SUSPICIOUS else "medium",
            raw_log=row,
        )
    def parse_dns(self, row: dict) -> Optional[Alert]:
        query = str(row.get("query", ""))
        if not query or query in (".", "-"):
            return None
        hostname = query.split(".")[0]
        entropy = _shannon_entropy(hostname)
        if entropy <= _DNS_ENTROPY_THRESHOLD:
            return None
        src_ip = row.get("id.orig_h", "unknown")
        summary = (
            f"High-entropy DNS query from {src_ip}: '{query}' "
            f"(entropy={entropy:.2f}) — possible DGA"
        )
        return _make_alert(
            summary=summary,
            severity="medium",
            raw_log=row,
        )
    def parse_http(self, row: dict) -> Optional[Alert]:
        user_agent = str(row.get("user_agent", "")).lower()
        if not user_agent or user_agent == "-":
            return None
        matched_tool = next(
            (tool for tool in _SUSPICIOUS_USER_AGENTS if tool in user_agent),
            None,
        )
        if not matched_tool:
            return None
        src_ip = row.get("id.orig_h", "unknown")
        uri = str(row.get("uri", "/"))[:200]
        summary = (
            f"Suspicious user-agent '{matched_tool}' from {src_ip} "
            f"requesting '{uri}'"
        )
        return _make_alert(
            summary=summary,
            severity="low",
            raw_log=row,
            tags=["T1071.001"],
        )
def _make_alert(
    summary: str,
    severity: str,
    raw_log: dict,
    tags: list[str],
) -> Alert:
    ts_str = raw_log.get("ts", "")
    try:
        ts = datetime.fromtimestamp(float(ts_str), tz=timezone.utc)
    except (ValueError, TypeError):
        ts = datetime.now(timezone.utc)
    return Alert(
        id=str(uuid.uuid4()),
        source="zeek",
        severity=severity,
        timestamp=ts,
        raw_log=raw_log,
        summary=summary[:500],
        tags=tags,
    )
