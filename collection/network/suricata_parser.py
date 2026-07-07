"""
collection/network/suricata_parser.py — Suricata EVE JSON alert parser.

Suricata is a Network Intrusion Detection System (NIDS). Unlike Zeek which
logs everything, Suricata specifically looks for *known bad* traffic patterns
using a rule set (similar to Snort rules). When it matches a rule, it writes
an alert to eve.json.

EVE (Extensible Event Format) JSON is Suricata's unified output format.
Each line is a JSON object with an 'event_type' field:
  - 'alert'    → signature match (what we care about)
  - 'dns'      → DNS events
  - 'http'     → HTTP logs
  - 'flow'     → flow/connection records
  - 'stats'    → performance metrics

Alert fields we use:
  alert.signature     → the rule that fired (e.g. 'ET TROJAN CobaltStrike Beacon')
  alert.category      → rule category (e.g. 'Trojan Activity')
  alert.severity      → Suricata priority 1=critical, 2=high, 3=medium, 4+=low
  src_ip, dest_ip     → connection parties
  proto               → TCP/UDP/ICMP
  timestamp           → ISO 8601

Data flow:
  Suricata writes eve.json → SuricataParser.tail_eve() reads line by line
  → filters event_type=alert → _map_severity() → Alert object → coordinator
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Iterator, Optional

from loguru import logger

from shared.schemas import Alert

# Suricata severity (priority) → our severity string
# Suricata uses 1 = highest priority (most critical) — inverse of intuition
_PRIORITY_MAP = {
    1: "critical",
    2: "high",
    3: "medium",
}

# Best-effort mapping of common Suricata rule categories to MITRE ATT&CK
# This is approximate — Suricata rules don't always include MITRE IDs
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
    """
    Reads Suricata's EVE JSON log file and converts alert events to Alert objects.

    Supports both live tailing (real-time) and batch parsing of eve.json.
    Only event_type='alert' lines are processed — all other event types
    are silently ignored.

    Usage:
        parser = SuricataParser()
        # Batch parse:
        alerts = parser.parse_file("/var/log/suricata/eve.json")
        # Or tail live:
        for alert in parser.tail_eve("/var/log/suricata/eve.json"):
            print(alert)
    """

    def tail_eve(self, path: str, poll_interval: float = 0.5) -> Iterator[Alert]:
        """
        Follow a live eve.json file, yielding Alert objects for each IDS match.

        Only lines with event_type='alert' are yielded — other event types
        (dns, http, stats, flow) are silently skipped.

        Args:
            path:          Path to Suricata's eve.json file.
            poll_interval: Seconds between reads when no new data available.

        Yields:
            Alert objects for each Suricata signature match.
        """
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(0, 2)   # tail mode — skip existing entries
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
        """
        Batch parse an existing eve.json file and return all alert events.

        Used for replaying historical Suricata logs during testing or demo.

        Args:
            path: Path to eve.json.

        Returns:
            List of Alert objects, one per Suricata signature match.
        """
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

    # ── Private methods ───────────────────────────────────────────────────────

    def _parse_line(self, line: str) -> Optional[Alert]:
        """
        Parse a single EVE JSON line and convert to Alert if it's an IDS alert.

        Args:
            line: Raw JSON string from eve.json.

        Returns:
            Alert if event_type is 'alert', None for all other event types.
        """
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
        """
        Convert a Suricata alert event dict to our Alert Pydantic model.

        Args:
            event: Parsed Suricata EVE JSON event with event_type='alert'.

        Returns:
            Validated Alert object.
        """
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

        # Map category to MITRE technique if known, else use generic T1071.001
        mitre_tag = _CATEGORY_TO_MITRE.get(category, "")
        tags = [mitre_tag] if mitre_tag else []

        # Parse ISO 8601 timestamp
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
        """
        Convert Suricata's priority integer to our severity string.

        Suricata uses 1=highest (counter-intuitive). Priority 4 and above
        are typically informational.

        Args:
            priority: Suricata alert priority (1=critical, 4+=low).

        Returns:
            Severity string: 'critical', 'high', 'medium', or 'low'.
        """
        return _PRIORITY_MAP.get(priority, "low")
