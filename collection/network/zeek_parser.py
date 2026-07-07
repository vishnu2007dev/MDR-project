"""
collection/network/zeek_parser.py — Zeek network log parser.

Zeek is a network analysis framework that captures all network traffic
and writes structured JSON logs. Think of it as a network protocol analyser
that runs continuously and logs everything to files:
  - conn.log   — every TCP/UDP connection (src, dst, port, duration, bytes)
  - dns.log    — every DNS query and response
  - http.log   — every HTTP request (URL, user-agent, status)
  - ssl.log    — TLS handshakes (certificate subjects, JA3 fingerprints)

What this module does:
  1. Reads Zeek JSON logs line by line (live tail or batch parse)
  2. Applies detection heuristics to identify suspicious traffic:
     - Long-duration connections (>300s) → possible C2 keepalive
     - Large data transfers (>10MB) → possible exfiltration
     - High-entropy DNS queries → possible DGA (domain generation algorithm)
     - Suspicious HTTP user-agents → tools like curl/wget/python-requests used by malware
  3. Returns Alert objects for anomalies — benign traffic is ignored

Shannon entropy for DGA detection:
  DGA domains are randomly generated (randomstring.com) — they have high
  character entropy (many unique characters relative to string length).
  Real domains like 'google.com' have entropy ~2.5. DGA domains score >3.5.

Data flow:
  Zeek writes conn.log → ZeekParser.tail() reads line by line
  → parse_conn() applies heuristics → Alert if suspicious → coordinator
"""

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

# Heuristic thresholds
_CONN_DURATION_SUSPICIOUS_S = 300.0   # 5 minutes continuous connection
_CONN_BYTES_SUSPICIOUS      = 10_000_000  # 10 MB transferred
_DNS_ENTROPY_THRESHOLD      = 3.5     # Shannon entropy above this = likely DGA

# User-agent strings associated with attacker tools / malware downloaders
_SUSPICIOUS_USER_AGENTS = {
    "curl", "wget", "python-requests", "python-urllib",
    "go-http-client", "powershell", "libwww-perl",
    "masscan", "nmap scripting engine", "zgrab",
}


def _shannon_entropy(s: str) -> float:
    """
    Calculate Shannon entropy of a string.

    Entropy measures unpredictability — randomly generated strings like DGA
    domains have high entropy because each character position is less
    predictable. Formula: H = -Σ p(x) * log2(p(x))

    Args:
        s: Input string (e.g. a DNS query name).

    Returns:
        Float entropy value. English text ≈ 3.5–4.5. DGA domains often > 4.5.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


class ZeekParser:
    """
    Parses Zeek JSON log files and emits Alert objects for suspicious traffic.

    Supports both real-time tailing (for live Zeek deployments) and batch
    parsing (for replaying captured logs during testing/demo).

    Usage:
        parser = ZeekParser()
        # Batch parse a file:
        alerts = parser.parse_file("conn", "/path/to/conn.log")
        # Or tail a live file:
        for alert in parser.tail("/path/to/conn.log"):
            print(alert)
    """

    def tail(self, log_file: str, poll_interval: float = 0.5) -> Iterator[dict]:
        """
        Follow a live Zeek log file, yielding new JSON objects as they appear.

        Zeek appends one JSON object per line to its log files. This method
        seeks to the end of the file and yields new lines as Zeek writes them.
        Used during live hunts when Zeek is actively monitoring the network.

        Args:
            log_file:      Path to a Zeek JSON log (conn.log, dns.log, etc.).
            poll_interval: Seconds between reads when no new data is available.

        Yields:
            Parsed JSON dicts from new log lines.
        """
        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                f.seek(0, 2)   # seek to end of file — ignore historical entries
                while True:
                    line = f.readline()
                    if line:
                        line = line.strip()
                        if line and not line.startswith("#"):   # skip Zeek comment headers
                            try:
                                yield json.loads(line)
                            except json.JSONDecodeError:
                                pass
                    else:
                        time.sleep(poll_interval)
        except OSError as exc:
            logger.error(f"ZeekParser.tail: cannot open {log_file}: {exc}")

    def parse_file(self, log_type: str, path: str) -> list[Alert]:
        """
        Batch parse an existing Zeek log file and return all suspicious alerts.

        Args:
            log_type: One of 'conn', 'dns', 'http', 'ssl'.
            path:     Path to the Zeek JSON log file.

        Returns:
            List of Alert objects for suspicious rows. Benign rows are skipped.
        """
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
        """
        Detect suspicious connections from a conn.log row.

        Flags:
          - duration > 300 seconds (C2 beaconing keepalive)
          - orig_bytes > 10MB (potential data exfiltration)

        Args:
            row: Single parsed line from Zeek conn.log.

        Returns:
            Alert if suspicious, None if benign.
        """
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
            tags=["T1071.001"],   # Application Layer Protocol: Web Protocols
        )

    def parse_dns(self, row: dict) -> Optional[Alert]:
        """
        Detect DGA domains from dns.log using Shannon entropy.

        Domain Generation Algorithms (DGAs) create random domain names
        programmatically. The resulting names have high character entropy
        unlike real human-readable domains.

        Args:
            row: Single parsed line from Zeek dns.log.

        Returns:
            Alert if query looks like DGA, None otherwise.
        """
        query = str(row.get("query", ""))
        if not query or query in (".", "-"):
            return None

        # Extract just the hostname part (without TLD) for entropy calculation
        # e.g. 'xkqzrt5.evil.com' → 'xkqzrt5'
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
            tags=["T1568.002"],   # Dynamic Resolution: Domain Generation Algorithms
        )

    def parse_http(self, row: dict) -> Optional[Alert]:
        """
        Detect suspicious HTTP user-agents from http.log.

        Legitimate browsers send identifiable user-agent strings.
        Malware and attacker tools (curl, wget, custom Python scripts)
        often send minimal or recognisable tool strings.

        Args:
            row: Single parsed line from Zeek http.log.

        Returns:
            Alert if suspicious user-agent detected, None otherwise.
        """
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
    """Create an Alert from a Zeek log row with common fields filled in."""
    ts_str = raw_log.get("ts", "")
    try:
        # Zeek timestamps are Unix epoch floats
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
