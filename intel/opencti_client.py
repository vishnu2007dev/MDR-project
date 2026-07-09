# sruthi and vishnu
from __future__ import annotations
import re
import requests
from loguru import logger
from shared.config import settings
from shared.schemas import IOC
class OpenCTIClient:
    def __init__(self) -> None:
        self._available = False
        self._base_url = ""
        self._headers: dict[str, str] = {}
        if not settings.opencti_url or not settings.opencti_token:
            logger.warning("OpenCTIClient: OPENCTI_URL or OPENCTI_TOKEN not set in .env")
            return
        self._base_url = settings.opencti_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {settings.opencti_token}",
            "Content-Type": "application/json",
        }
        self._available = self._check_availability()
    def search_indicator(self, value: str) -> dict:
        if not self._available or not self._is_real_ioc(value):
            return _empty_indicator(value)
        safe_value = value.replace('"', '\\"').replace("\\", "\\\\")
        safe_val = value.replace('"', '\\"').replace("\\", "\\\\")
        query = f"""
        {{
          indicators(
            first: 5,
            filters: {{
              mode: and,
              filters: [{{key: "value", values: ["{safe_val}"]}}],
              filterGroups: []
            }}
          ) {{
            edges {{
              node {{
                id
                name
                confidence
                description
              }}
            }}
          }}
        }}
        """
        try:
            response = requests.post(
                f"{self._base_url}/graphql",
                headers=self._headers,
                json={"query": query},
                timeout=10,
                verify=False,
            )
            response.raise_for_status()
            data = response.json()
            if "errors" in data:
                logger.error(
                    f"OpenCTIClient.search_indicator GraphQL error for '{value}': "
                    f"{data['errors'][0].get('message','')}"
                )
                return _empty_indicator(value)
            edges = data.get("data", {}).get("indicators", {}).get("edges", [])
            if not edges:
                return _empty_indicator(value)
            node = edges[0]["node"]
            name = node.get("name", value)
            confidence = node.get("confidence", 0) or 0
            description = (node.get("description", "") or "")[:300]
            summary = (
                f"OpenCTI: '{value}' is a known indicator. "
                f"Confidence={confidence}/100. "
                f"Labels: {', '.join(labels[:3]) if labels else 'none'}. "
                f"{description[:150]}"
            )
            logger.info(
                f"OpenCTIClient: indicator found for '{value}' confidence={confidence}"
            )
            return {
                "found":       True,
                "name":        name,
                "confidence":  confidence,
                "labels":      labels,
                "description": description,
                "summary":     summary,
            }
        except Exception as exc:
            logger.error(f"OpenCTIClient.search_indicator failed for '{value}': {exc}")
            return _empty_indicator(value)
    def get_technique_actors(self, technique_id: str) -> str:
        if not self._available or not technique_id or technique_id == "T0000":
            return ""
        safe_tid = technique_id.replace('"', '\\"')
        query = f"""
        {{
          attackPatterns(
            first: 1,
            filters: {{
              mode: and,
              filters: [{{key: "x_mitre_id", values: ["{safe_tid}"]}}],
              filterGroups: []
            }}
          ) {{
            edges {{
              node {{
                id
                name
              }}
            }}
          }}
        }}
        """
        try:
            response = requests.post(
                f"{self._base_url}/graphql",
                headers=self._headers,
                json={"query": query},
                timeout=10,
                verify=False,
            )
            response.raise_for_status()
            data = response.json()
            if "errors" in data:
                return ""
            edges = data.get("data", {}).get("attackPatterns", {}).get("edges", [])
            if not edges:
                return ""
            pattern_name = edges[0]["node"].get("name", technique_id)
            return (
                f"OpenCTI: Technique {technique_id} ({pattern_name}) is present "
                f"in the OpenCTI knowledge graph."
            )
        except Exception as exc:
            logger.error(f"OpenCTIClient.get_technique_actors failed for '{technique_id}': {exc}")
            return ""
    def enrich_iocs(self, iocs: list[IOC]) -> str:
        if not iocs or not self._available:
            return ""
        lines = ["OpenCTI Intelligence:"]
        found_any = False
        for ioc in iocs[:8]:
            if not self._is_real_ioc(ioc.value):
                continue
            result = self.search_indicator(ioc.value)
            if result["found"]:
                found_any = True
                lines.append(f"  {result['summary']}")
        return "\n".join(lines) if found_any else ""
    def is_available(self) -> bool:
        return self._available
    def _check_availability(self) -> bool:
        try:
            response = requests.post(
                f"{self._base_url}/graphql",
                headers=self._headers,
                json={"query": "{ about { version } }"},
                timeout=5,
                verify=False,
            )
            ok = response.status_code == 200
            if ok:
                logger.info(f"OpenCTIClient connected to {self._base_url}")
            else:
                logger.warning(f"OpenCTIClient: returned {response.status_code}")
            return ok
        except Exception as exc:
            logger.warning(f"OpenCTIClient: not reachable — {exc}")
            return False
    @staticmethod
    def _is_real_ioc(value: str) -> bool:
        if not value or " " in value or len(value) > 253:
            return False
        if re.match(r'^[0-9a-fA-F]{32,64}$', value):
        if "." in value and len(value) >= 4:
        return False
def _empty_indicator(value: str) -> dict:
    return {
        "found":       False,
        "name":        value,
        "confidence":  0,
        "labels":      [],
        "description": "",
        "summary":     f"OpenCTI: no data found for '{value}'.",
    }
opencti_client = OpenCTIClient()
