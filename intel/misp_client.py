"""
intel/misp_client.py — MISP threat intelligence IOC lookup client.

MISP (Malware Information Sharing Platform) is a community-driven threat
intelligence database. Your local MISP instance is running at the URL in
settings.misp_url and is pre-seeded with threat feeds.

What this module does:
  1. Takes an IOC value (IP, domain, or hash)
  2. Searches MISP for matching attributes across all events
  3. Returns a structured summary: threat level, tags, event description
  4. The Intel Agent uses this to enrich its LLM prompt with real intel

Why pymisp instead of raw HTTP?
  - pymisp handles authentication (API key in header), SSL, and JSON parsing
  - It provides typed search methods (search_attributes, search_events)
  - Error handling is built in — no need to parse MISP's error JSON format

Security:
  - MISP API key comes from settings.misp_key (loaded from .env), never hardcoded
  - verify_ssl=False only for dev (self-signed cert) — set True in production
  - IOC values are passed as search parameters, not interpolated into URLs
  - Results are validated for expected fields before being used
"""

from __future__ import annotations

from loguru import logger

from shared.config import settings
from shared.schemas import IOC

try:
    from pymisp import PyMISP, MISPEvent
    _PYMISP_AVAILABLE = True
except ImportError:
    _PYMISP_AVAILABLE = False
    logger.warning("pymisp not installed — MISP enrichment disabled")


# Map MISP threat level IDs to human-readable strings
# MISP uses integers: 1=High, 2=Medium, 3=Low, 4=Undefined
_THREAT_LEVEL_MAP = {
    "1": "HIGH",
    "2": "MEDIUM",
    "3": "LOW",
    "4": "UNDEFINED",
}

# Map IOC types to MISP attribute type strings
_IOC_TYPE_TO_MISP = {
    "ip":     ["ip-dst", "ip-src", "ip-dst|port"],
    "domain": ["domain", "hostname", "url"],
    "hash":   ["md5", "sha1", "sha256", "filename|md5", "filename|sha256"],
}


class MISPClient:
    """
    Searches the local MISP instance for IOC matches.

    All methods return empty results (not exceptions) when MISP is
    unavailable — a missing threat intel feed should never stop a hunt.

    Usage:
        client = MISPClient()
        result = client.search_ioc("185.220.101.47", "ip")
        print(result["threat_level"], result["tags"])
    """

    def __init__(self) -> None:
        """Connect to MISP using credentials from settings."""
        self._available: bool | None = None
        self._misp = None

        if not _PYMISP_AVAILABLE:
            self._available = False
            return

        if not settings.misp_url or not settings.misp_key:
            logger.warning("MISPClient: MISP_URL or MISP_KEY not set in .env")
            self._available = False
            return

    def _ensure_available(self) -> bool:
        """Lazy MISP connect — PyMISP handshake is slow on first import."""
        if self._available is not None:
            return self._available
        if not _PYMISP_AVAILABLE or not settings.misp_url or not settings.misp_key:
            self._available = False
            return False
        try:
            self._misp = PyMISP(
                url=settings.misp_url,
                key=settings.misp_key,
                ssl=False,   # self-signed cert in dev — set True in production
            )
            self._available = True
            logger.info(f"MISPClient connected to {settings.misp_url}")
        except Exception as exc:
            logger.error(f"MISPClient: failed to connect to MISP: {exc}")
            self._available = False
        return self._available

    def search_ioc(self, value: str, ioc_type: str) -> dict:
        """
        Search MISP for a single IOC value.

        Args:
            value:    The IOC value to search (e.g. '185.220.101.47').
            ioc_type: One of 'ip', 'domain', 'hash'.

        Returns:
            Dict with keys:
              found         (bool)  — whether MISP has any matching attributes
              threat_level  (str)   — 'HIGH', 'MEDIUM', 'LOW', or 'UNKNOWN'
              tags          (list)  — MISP galaxy tags (e.g. ['misp-galaxy:tool="Cobalt Strike"'])
              event_count   (int)   — how many MISP events reference this IOC
              summary       (str)   — brief human-readable description
        """
        if not self._ensure_available():
            return _empty_result(value)

        misp_types = _IOC_TYPE_TO_MISP.get(ioc_type, ["ip-dst"])

        try:
            # Search across all attribute types for this IOC type
            attributes = self._misp.search(
                controller="attributes",
                value=value,
                type_attribute=misp_types,
                limit=10,
                pythonify=True,
            )

            if not attributes:
                return _empty_result(value)

            # Collect tags and threat levels from all matching attributes
            all_tags: set[str] = set()
            threat_levels: list[str] = []
            event_ids: set[int] = set()

            for attr in attributes:
                # Add attribute-level tags
                for tag in getattr(attr, "Tag", []):
                    all_tags.add(tag.get("name", ""))

                # Track unique events this attribute belongs to
                event_id = getattr(attr, "event_id", None)
                if event_id:
                    event_ids.add(int(event_id))

            # Fetch event-level threat levels for the matched events
            for event_id in list(event_ids)[:5]:   # cap at 5 events
                try:
                    event = self._misp.get_event(event_id, pythonify=True)
                    level = str(getattr(event, "threat_level_id", "4"))
                    threat_levels.append(_THREAT_LEVEL_MAP.get(level, "UNKNOWN"))
                    # Also collect event-level tags
                    for tag in getattr(event, "Tag", []):
                        all_tags.add(tag.get("name", ""))
                except Exception:
                    pass

            # Use the highest threat level found across all events
            priority = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "UNKNOWN": 3}
            best_level = min(threat_levels, key=lambda x: priority.get(x, 3)) \
                if threat_levels else "UNKNOWN"

            clean_tags = sorted(t for t in all_tags if t)[:10]

            summary = (
                f"MISP: {value} found in {len(event_ids)} event(s). "
                f"Threat level: {best_level}. "
                f"Tags: {', '.join(clean_tags[:3]) if clean_tags else 'none'}."
            )

            logger.info(
                f"MISPClient: '{value}' found — level={best_level} "
                f"events={len(event_ids)} tags={len(clean_tags)}"
            )

            return {
                "found":        True,
                "threat_level": best_level,
                "tags":         clean_tags,
                "event_count":  len(event_ids),
                "summary":      summary,
            }

        except Exception as exc:
            logger.error(f"MISPClient.search_ioc failed for '{value}': {exc}")
            return _empty_result(value)

    def enrich_iocs(self, iocs: list[IOC]) -> str:
        """
        Enrich a list of IOCs with MISP context and return a summary string.

        Called by the Intel Agent before its LLM reasoning step.
        The returned string is injected as additional context.

        Args:
            iocs: List of IOC objects from endpoint/network/identity agents.

        Returns:
            Multi-line string summarising MISP findings for all IOCs.
            Empty string if no IOCs or MISP unavailable.
        """
        if not iocs or not self._ensure_available():
            return ""

        lines = ["MISP Threat Intelligence:"]
        found_any = False

        for ioc in iocs[:10]:  # cap to avoid rate limiting
            result = self.search_ioc(ioc.value, ioc.type)
            if result["found"]:
                found_any = True
                lines.append(f"  {result['summary']}")

        if not found_any:
            return "MISP: No matches found for extracted IOCs."

        return "\n".join(lines)

    def is_available(self) -> bool:
        """Return True if MISP is reachable."""
        return self._ensure_available()


def _empty_result(value: str) -> dict:
    """Return a safe empty result when MISP is unavailable or has no match."""
    return {
        "found":        False,
        "threat_level": "UNKNOWN",
        "tags":         [],
        "event_count":  0,
        "summary":      f"MISP: no data found for '{value}'.",
    }


# Module-level singleton
misp_client = MISPClient()
