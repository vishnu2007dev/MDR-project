# sruthi and vishnu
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
_THREAT_LEVEL_MAP = {
    "1": "HIGH",
    "2": "MEDIUM",
    "3": "LOW",
    "4": "UNDEFINED",
}
_IOC_TYPE_TO_MISP = {
    "ip":     ["ip-dst", "ip-src", "ip-dst|port"],
    "domain": ["domain", "hostname", "url"],
    "hash":   ["md5", "sha1", "sha256", "filename|md5", "filename|sha256"],
}
class MISPClient:
    def __init__(self) -> None:
        self._available = False
        self._misp = None
        if not _PYMISP_AVAILABLE:
            return
        if not settings.misp_url or not settings.misp_key:
            logger.warning("MISPClient: MISP_URL or MISP_KEY not set in .env")
            return
        try:
            self._misp = PyMISP(
                url=settings.misp_url,
                key=settings.misp_key,
            )
            self._available = True
            logger.info(f"MISPClient connected to {settings.misp_url}")
        except Exception as exc:
            logger.error(f"MISPClient: failed to connect to MISP: {exc}")
    def search_ioc(self, value: str, ioc_type: str) -> dict:
        if not self._available:
            return _empty_result(value)
        misp_types = _IOC_TYPE_TO_MISP.get(ioc_type, ["ip-dst"])
        try:
            attributes = self._misp.search(
                controller="attributes",
                value=value,
                type_attribute=misp_types,
                limit=10,
                pythonify=True,
            )
            if not attributes:
                return _empty_result(value)
            all_tags: set[str] = set()
            threat_levels: list[str] = []
            event_ids: set[int] = set()
            for attr in attributes:
                for tag in getattr(attr, "Tag", []):
                    all_tags.add(tag.get("name", ""))
                event_id = getattr(attr, "event_id", None)
                if event_id:
                    event_ids.add(int(event_id))
                try:
                    event = self._misp.get_event(event_id, pythonify=True)
                    level = str(getattr(event, "threat_level_id", "4"))
                    threat_levels.append(_THREAT_LEVEL_MAP.get(level, "UNKNOWN"))
                    for tag in getattr(event, "Tag", []):
                        all_tags.add(tag.get("name", ""))
                except Exception:
                    pass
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
        if not iocs or not self._available:
            return ""
        lines = ["MISP Threat Intelligence:"]
        found_any = False
            result = self.search_ioc(ioc.value, ioc.type)
            if result["found"]:
                found_any = True
                lines.append(f"  {result['summary']}")
        if not found_any:
            return "MISP: No matches found for extracted IOCs."
        return "\n".join(lines)
    def is_available(self) -> bool:
        return self._available
def _empty_result(value: str) -> dict:
    return {
        "found":        False,
        "threat_level": "UNKNOWN",
        "tags":         [],
        "event_count":  0,
        "summary":      f"MISP: no data found for '{value}'.",
    }
misp_client = MISPClient()
