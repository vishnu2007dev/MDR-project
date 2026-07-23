"""
shared/ioc_utils.py — Validate and extract real IOC values.

phi3 often invents prose placeholders like "suspicious_external_ip" instead of
literal IPs/domains/hashes. These helpers reject that junk and pull real
indicators from alert text / raw_log when possible.
"""

from __future__ import annotations

import re
from typing import Any

from shared.schemas import Alert, IOC

# IPv4 (simple — good enough for SOC lab indicators)
_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b"
)

# Domain / hostname — require a plausible public/lab TLD (blocks process.Start, System.IO, etc.)
_DOMAIN_TLDS = frozenset({
    "com", "net", "org", "io", "co", "info", "biz", "edu", "gov", "mil",
    "local", "lan", "lab", "internal", "corp", "home", "test", "dev",
    "uk", "us", "in", "au", "de", "fr", "ca", "ru", "cn", "jp", "br",
    "xyz", "online", "site", "tech", "app", "cloud", "security",
})
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.IGNORECASE,
)

# MD5 / SHA1 / SHA256
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")

# Ban list / patterns for LLM hallucinated "IOCs"
_BAD_SUBSTRINGS = (
    "suspicious",
    "internal or external",
    "from t1",
    "from t2",
    "alert",
    "memory access",
    "credential",
    "lateral",
    "beacon",
    "admin share",
    "mimikatz",
    "non-server",
    "potential",
    "unknown",
    "example",
    "placeholder",
    "process.start",
    "fullyqualified",
    "categoryinfo",
    "atomicredteam",
    "pathtoatomics",
)


def normalise_ioc_type(raw_type: str) -> str:
    """Map LLM type strings to ip | domain | hash."""
    t = str(raw_type).lower().strip()
    if t in ("ip", "ipv4", "ipv6", "ip_address"):
        return "ip"
    if t in ("domain", "hostname", "fqdn", "url"):
        return "domain"
    if t in ("hash", "md5", "sha1", "sha256", "sha256hash", "file_hash"):
        return "hash"
    return "ip"


def is_valid_ioc_value(ioc_type: str, value: str) -> bool:
    """
    Return True only if value looks like a real indicator of the given type.

    Rejects LLM prose such as 'suspicious_external_ip' or full alert sentences.
    """
    v = (value or "").strip()
    if not v or len(v) < 4 or len(v) > 256:
        return False
    if " " in v and ioc_type != "hash":
        # Real IPs/domains don't contain spaces; prose usually does
        return False
    lower = v.lower()
    if any(bad in lower for bad in _BAD_SUBSTRINGS):
        return False
    if lower in {"localhost", "127.0.0.1", "0.0.0.0", "n/a", "none", "null"}:
        return False

    t = normalise_ioc_type(ioc_type)
    if t == "ip":
        return bool(_IP_RE.fullmatch(v))
    if t == "domain":
        # Must be all-lowercase-looking hostname style; reject CamelCase method names
        if any(ch.isupper() for ch in v):
            return False
        if not _DOMAIN_RE.fullmatch(v):
            return False
        if "\\" in v or "/" in v:
            return False
        tld = v.rsplit(".", 1)[-1].lower()
        if tld not in _DOMAIN_TLDS:
            return False
        # Reject single-label-before-tld that looks like code (e.g. process.Start already blocked)
        labels = v.lower().split(".")
        if any(lbl in {"process", "system", "exception", "object", "method"} for lbl in labels):
            return False
        return True
    if t == "hash":
        return bool(_HASH_RE.fullmatch(v))
    return False


def parse_llm_iocs(raw_iocs: list[Any], *, source: str = "agent") -> list[IOC]:
    """Validate LLM-produced IOC dicts; drop hallucinations."""
    parsed: list[IOC] = []
    seen: set[tuple[str, str]] = set()
    for raw in raw_iocs or []:
        if not isinstance(raw, dict):
            continue
        try:
            ioc_type = normalise_ioc_type(raw.get("type", "ip"))
            value = str(raw.get("value", "")).strip()
            if not is_valid_ioc_value(ioc_type, value):
                continue
            key = (ioc_type, value.lower())
            if key in seen:
                continue
            seen.add(key)
            conf = float(raw.get("confidence", 0.5))
            conf = max(0.0, min(1.0, conf))
            parsed.append(
                IOC(
                    value=value,
                    type=ioc_type,
                    confidence=conf,
                    source=str(raw.get("source") or source),
                )
            )
        except Exception:
            continue
    return parsed


def _walk_strings(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _walk_strings(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _walk_strings(v, out, depth + 1)


def extract_iocs_from_alerts(alerts: list[Alert], *, max_iocs: int = 10) -> list[IOC]:
    """
    Deterministically pull IPs / domains / hashes from alert summaries + raw_log.

    Used to backfill when the LLM fails to emit literal IOC values.
    """
    found: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, value: str, confidence: float) -> None:
        if not is_valid_ioc_value(ioc_type, value):
            return
        key = (ioc_type, value.lower())
        if key in seen:
            return
        seen.add(key)
        found.append(
            IOC(
                value=value,
                type=ioc_type,
                confidence=confidence,
                source="alert_extract",
            )
        )

    for alert in alerts:
        blobs: list[str] = [alert.summary]
        _walk_strings(alert.raw_log, blobs)
        text = "\n".join(blobs)
        for ip in _IP_RE.findall(text):
            _add("ip", ip, 0.85)
        for domain in _DOMAIN_RE.findall(text):
            # Skip version-like false positives (e.g. jquery path pieces already filtered)
            if domain.lower().endswith((".exe", ".dll", ".js", ".min.js")):
                continue
            _add("domain", domain, 0.75)
        for digest in _HASH_RE.findall(text):
            _add("hash", digest, 0.9)
        if len(found) >= max_iocs:
            break

    return found[:max_iocs]


def merge_iocs(*groups: list[IOC], max_iocs: int = 12) -> list[IOC]:
    """Deduplicate IOC lists, prefer higher confidence."""
    best: dict[tuple[str, str], IOC] = {}
    for group in groups:
        for ioc in group:
            key = (ioc.type, ioc.value.lower())
            prev = best.get(key)
            if prev is None or ioc.confidence > prev.confidence:
                best[key] = ioc
    return sorted(best.values(), key=lambda i: i.confidence, reverse=True)[:max_iocs]


def coerce_finding_fields(raw: dict, agent_name: str) -> dict:
    """Ensure required AgentFinding fields exist before Pydantic validation."""
    cleaned = dict(raw)
    cleaned["agent_name"] = agent_name
    cleaned.pop("iocs", None)
    cleaned.setdefault("summary", f"{agent_name} agent completed analysis.")
    cleaned.setdefault("confidence", 0.5)
    cleaned.setdefault("mitre_technique", "T0000")
    cleaned.setdefault("recommended_action", "Review alerts and extracted IOCs.")
    try:
        cleaned["confidence"] = max(0.0, min(1.0, float(cleaned["confidence"])))
    except (TypeError, ValueError):
        cleaned["confidence"] = 0.5
    # Keep only known keys (+ alert_id optional)
    allowed = {
        "agent_name", "alert_id", "summary", "confidence",
        "mitre_technique", "recommended_action",
    }
    return {k: v for k, v in cleaned.items() if k in allowed}
