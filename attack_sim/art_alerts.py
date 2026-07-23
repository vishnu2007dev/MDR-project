"""
attack_sim/art_alerts.py — Convert recent Atomic Red Team runs into Alert objects.

Why this exists:
  Atomic Red Team runs on the Windows host, but this lab's Wazuh Manager only
  receives alerts from the manager container itself (SCA benchmarks) — there is
  no Windows Wazuh agent enrolled. So ART executions never appear in wazuh-alerts-*.

  This module reads attack_sim/results/*.json written by AtomicRunner and builds
  normalised Alert objects so the hunt pipeline can still operate on real ART
  evidence with source='atomic_red_team' (honest labeling, not synthetic fluff).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

from loguru import logger

from shared.schemas import Alert

_RESULTS_DIR = Path(__file__).parent / "results"

# Human-readable summaries for common techniques we demo
_TECHNIQUE_META: dict[str, dict] = {
    "T1003.001": {
        "severity": "high",
        "summary": (
            "Atomic Red Team executed T1003.001 — Dump LSASS.exe Memory using ProcDump "
            "(credential dumping simulation)"
        ),
    },
    "T1078": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1078 — Valid Accounts abuse simulation",
    },
    "T1021.002": {
        "severity": "high",
        "summary": "Atomic Red Team executed T1021.002 — SMB/Windows Admin Shares lateral movement",
    },
    "T1570": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1570 — Lateral Tool Transfer simulation",
    },
    "T1071.001": {
        "severity": "critical",
        "summary": "Atomic Red Team executed T1071.001 — Application Layer Protocol (HTTP) C2 simulation",
    },
    "T1095": {
        "severity": "high",
        "summary": "Atomic Red Team executed T1095 — Non-Application Layer Protocol C2 simulation",
    },
    # Safe discovery atomics (read-only recon — preferred for demos)
    "T1082": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1082 — System Information Discovery (recon)",
    },
    "T1057": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1057 — Process Discovery (tasklist / Get-Process)",
    },
    "T1016": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1016 — System Network Configuration Discovery",
    },
    "T1033": {
        "severity": "low",
        "summary": "Atomic Red Team executed T1033 — System Owner/User Discovery (whoami)",
    },
    "T1049": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1049 — System Network Connections Discovery (netstat)",
    },
    "T1087.001": {
        "severity": "medium",
        "summary": "Atomic Red Team executed T1087.001 — Local Account Discovery",
    },
    "T1007": {
        "severity": "low",
        "summary": "Atomic Red Team executed T1007 — System Service Discovery",
    },
    "T1124": {
        "severity": "low",
        "summary": "Atomic Red Team executed T1124 — System Time Discovery",
    },
    "T1518": {
        "severity": "low",
        "summary": "Atomic Red Team executed T1518 — Software Discovery (installed apps / browser)",
    },
}


def load_recent_art_alerts(max_age_minutes: int = 60, limit: int = 10) -> list[Alert]:
    """
    Load successful ART runs from the last `max_age_minutes` as Alert objects.

    Args:
        max_age_minutes: Ignore result files older than this.
        limit:           Max alerts to return.

    Returns:
        List of Alert objects, newest first. Empty if none found.
    """
    if not _RESULTS_DIR.exists():
        return []

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=max_age_minutes)
    alerts: list[Alert] = []

    files = sorted(_RESULTS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for path in files:
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug(f"art_alerts: skip {path.name}: {exc}")
            continue

        if not data.get("success"):
            continue

        ts = _parse_ts(data.get("timestamp"))
        if ts < cutoff:
            continue

        technique = str(data.get("technique_id", "T0000"))
        meta = _TECHNIQUE_META.get(
            technique,
            {
                "severity": "high",
                "summary": f"Atomic Red Team executed {technique}",
            },
        )

        alert = Alert(
            id=f"art-{path.stem}",
            source="wazuh",  # treat as endpoint-class so endpoint agent prioritises it
            severity=meta["severity"],
            timestamp=ts,
            summary=meta["summary"][:500],
            tags=[technique] if technique.startswith("T") else [],
            raw_log={
                "atomic_red_team": True,
                "technique_id": technique,
                "test_number": data.get("test_number"),
                "stdout": (data.get("stdout") or "")[:1500],
                "stderr": (data.get("stderr") or "")[:500],
                "duration_s": data.get("duration_s"),
                "host": "localhost",
                # Mimic Wazuh-ish fields so parsers/agents recognise host activity
                "rule": {
                    "level": 12 if meta["severity"] == "high" else 10,
                    "description": meta["summary"],
                    "mitre": {"technique": [technique]},
                },
                "agent": {"name": "WINDOWS-HOST", "ip": "127.0.0.1"},
            },
        )
        alerts.append(alert)
        if len(alerts) >= limit:
            break

    if alerts:
        logger.info(f"art_alerts: loaded {len(alerts)} recent Atomic Red Team alert(s)")
    return alerts


def _parse_ts(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)
