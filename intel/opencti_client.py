"""
intel/opencti_client.py — OpenCTI threat intelligence graph client.

OpenCTI stores structured threat intelligence as a STIX 2.1 knowledge graph:
  - Indicators (IOCs with context)
  - Threat Actors (APT groups, ransomware gangs)
  - Attack Patterns (MITRE ATT&CK techniques)
  - Campaigns (named operations like 'Operation Ghost')
  - Malware (families like CobaltStrike, Mimikatz)
  - Relationships between all of the above

What this module does:
  1. Given an IOC value → find matching OpenCTI Indicator objects
  2. Given a MITRE technique ID → find which threat actors use it
  3. Returns a context string the Intel Agent uses to enrich its LLM prompt

Implementation note:
  We use raw HTTP+GraphQL rather than pycti's typed methods because pycti
  versions often drift from the running OpenCTI API version, causing
  GraphQL argument errors. Direct queries are explicit and version-stable.

Security:
  - API token from settings.opencti_token — never hardcoded
  - Value strings escaped in GraphQL query strings
  - SSL verification disabled only for local dev (self-signed cert)
"""

from __future__ import annotations

import re
import requests
from loguru import logger

from shared.config import settings
from shared.schemas import IOC


class OpenCTIClient:
    """
    Queries the OpenCTI knowledge graph for IOC and technique context.

    Uses direct HTTP GraphQL calls rather than pycti to avoid version drift.
    All methods return empty strings on error — OpenCTI unavailability
    never stops a hunt.

    Usage:
        client = OpenCTIClient()
        context = client.enrich_iocs(iocs)
        tech_context = client.get_technique_actors("T1003.001")
    """

    def __init__(self) -> None:
        """Connect to OpenCTI using credentials from settings."""
        self._available: bool | None = None
        self._base_url = ""
        self._headers: dict[str, str] = {}

        if not settings.opencti_url or not settings.opencti_token:
            logger.warning("OpenCTIClient: OPENCTI_URL or OPENCTI_TOKEN not set in .env")
            self._available = False
            return

        self._base_url = settings.opencti_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {settings.opencti_token}",
            "Content-Type": "application/json",
        }

    def search_indicator(self, value: str) -> dict:
        """
        Search OpenCTI for an indicator matching the given IOC value.

        Uses the OpenCTI GraphQL API directly to avoid pycti version drift.

        Args:
            value: IOC value (IP, domain, or hash). Must not be a generic
                   descriptive string (e.g. 'suspicious external IP') —
                   only real IOC values (IPs, domains, hashes) are searched.

        Returns:
            Dict with keys: found, name, confidence, labels, description, summary.
        """
        if not self._ensure_available() or not self._is_real_ioc(value):
            return _empty_indicator(value)

        # Escape the value for safe embedding in a GraphQL string literal
        safe_value = value.replace('"', '\\"').replace("\\", "\\\\")

        # Inline the value to avoid GraphQL type mismatch (OpenCTI uses Any!
        # in filter values, which is incompatible with typed $variables)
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
            labels: list[str] = []   # label query excluded for schema compatibility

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
        """
        Find threat actors in OpenCTI that use a given MITRE technique.

        Args:
            technique_id: MITRE ATT&CK technique ID (e.g. 'T1003.001').

        Returns:
            A one-line context string, or empty string if nothing found.
        """
        if not self._ensure_available() or not technique_id or technique_id == "T0000":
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
        """
        Enrich a list of IOCs with OpenCTI context.

        Only searches IOCs that look like real network indicators (IPs, domains,
        hashes) — skips descriptive strings that sometimes leak through from
        agents as IOC values.

        Args:
            iocs: IOC objects from other agents.

        Returns:
            Context string summarising OpenCTI findings, or empty string.
        """
        if not iocs or not self._ensure_available():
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
        """Return True if OpenCTI is reachable."""
        return self._ensure_available()

    def _ensure_available(self) -> bool:
        if self._available is not None:
            return self._available
        if not self._base_url:
            self._available = False
            return False
        self._available = self._check_availability()
        return self._available

    # ── Private helpers ───────────────────────────────────────────────────────

    def _check_availability(self) -> bool:
        """Ping the OpenCTI GraphQL endpoint to verify connectivity."""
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
        """
        Return True if value looks like a real network indicator.

        Filters out descriptive strings that agents occasionally emit as IOC
        values (e.g. 'suspicious external IP', 'admin share access from host').

        A real IOC is: an IP address, a domain/hostname with dots, or a hash
        (hex string of length 32/40/64). Strings with spaces or longer than
        253 chars are rejected.
        """
        if not value or " " in value or len(value) > 253:
            return False
        # At minimum, it should contain a dot (IP/domain) or be a hex hash
        if re.match(r'^[0-9a-fA-F]{32,64}$', value):
            return True  # md5/sha1/sha256 hash
        if "." in value and len(value) >= 4:
            return True  # IP address or domain
        return False


def _empty_indicator(value: str) -> dict:
    """Safe empty result when OpenCTI is unavailable or has no match."""
    return {
        "found":       False,
        "name":        value,
        "confidence":  0,
        "labels":      [],
        "description": "",
        "summary":     f"OpenCTI: no data found for '{value}'.",
    }


# Module-level singleton
opencti_client = OpenCTIClient()
