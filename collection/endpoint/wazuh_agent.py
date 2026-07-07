"""
collection/endpoint/wazuh_agent.py — Wazuh Manager REST API alert collector.

Wazuh is the core endpoint detection layer of this SOC. It runs an agent
on monitored hosts that sends security events to a central Wazuh Manager.
The Manager's REST API lets us pull those events as structured JSON.

What this module does:
  1. Authenticates to the Wazuh Manager using JWT (token refresh on 401)
  2. Pulls recent alerts from the Wazuh Alerts API
  3. Normalises raw Wazuh JSON into our Alert Pydantic model
  4. Maps Wazuh rule levels (1-15) to our severity strings

Why JWT instead of basic auth on every request?
  - Wazuh's API requires JWT — basic auth only works on the /security/user/authenticate endpoint
  - Once authenticated, the token is cached in memory and reused
  - On 401 (token expired), we re-auth once and retry — no infinite loops

Wazuh alert structure (relevant fields):
  _id          → our Alert.id
  _source.rule.level  → 1-5=low, 6-11=medium, 12-14=high, 15=critical
  _source.rule.description → our Alert.summary
  _source.rule.mitre.technique → our Alert.tags (MITRE IDs)
  _source.@timestamp → our Alert.timestamp
  _source.agent.name → which host it came from

Security:
  - Credentials from .env (WAZUH_USER, WAZUH_PASS) — never hardcoded
  - verify_ssl=False only for dev (self-signed Wazuh cert) — set True in prod
  - JWT stored in instance memory only, not logged or written to disk
  - Re-auth limited to ONE retry per request to prevent infinite auth loops
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

import requests
import urllib3
from loguru import logger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from shared.config import settings
from shared.schemas import Alert

# Wazuh rule level → severity mapping
# Reference: https://documentation.wazuh.com/current/user-manual/rules-syntax/
_LEVEL_TO_SEVERITY = {
    range(1,  6):  "low",
    range(6,  12): "medium",
    range(12, 15): "high",
    range(15, 16): "critical",
}


def _map_level(level: int) -> str:
    """Map a Wazuh rule level integer to our severity string."""
    for level_range, severity in _LEVEL_TO_SEVERITY.items():
        if level in level_range:
            return severity
    return "low"   # default for unknown levels


class WazuhAgent:
    """
    Authenticates to Wazuh Manager REST API and pulls normalised alerts.

    Maintains a JWT in memory and automatically re-authenticates on token
    expiry (HTTP 401), retrying the original request once.

    Usage:
        agent = WazuhAgent()
        alerts = agent.get_alerts(limit=50)
        for alert in alerts:
            print(alert.severity, alert.summary)
    """

    def __init__(self) -> None:
        """Initialise without authenticating — lazy auth on first request."""
        self._token: Optional[str] = None
        self._base_url = settings.wazuh_url.rstrip("/")
        self._available = self._check_availability()

    def get_alerts(self, limit: int = 50, min_level: int = 3) -> list[Alert]:
        """
        Pull recent alerts from the Wazuh Manager alerts index.

        Args:
            limit:     Maximum number of alerts to return (1–500).
            min_level: Minimum Wazuh rule level to include (1–15).
                       Default 3 avoids very noisy low-level informational events.

        Returns:
            List of normalised Alert objects, newest first.
        """
        if not self._available:
            logger.debug("WazuhAgent: not available — returning empty alert list")
            return []

        try:
            token = self._get_token()
            headers = {"Authorization": f"Bearer {token}"}

            params = {
                "limit":    min(limit, 500),
                "sort":     "-timestamp",    # newest first
                "q":        f"rule.level>={min_level}",
            }

            response = requests.get(
                f"{self._base_url}/alerts",
                headers=headers,
                params=params,
                verify=False,
                timeout=15,
            )

            # Handle token expiry — re-auth once and retry
            if response.status_code == 401:
                logger.warning("WazuhAgent: token expired — re-authenticating")
                self._token = None
                token = self._get_token()
                headers["Authorization"] = f"Bearer {token}"
                response = requests.get(
                    f"{self._base_url}/alerts",
                    headers=headers,
                    params=params,
                    verify=False,
                    timeout=15,
                )

            response.raise_for_status()
            raw = response.json()

            alerts_raw = raw.get("data", {}).get("affected_items", [])
            alerts = []
            for item in alerts_raw:
                try:
                    alert = self._normalise(item)
                    alerts.append(alert)
                except Exception as exc:
                    logger.warning(f"WazuhAgent: skipping malformed alert: {exc}")

            logger.info(f"WazuhAgent: pulled {len(alerts)} alerts (min_level={min_level})")
            return alerts

        except requests.RequestException as exc:
            logger.error(f"WazuhAgent.get_alerts failed: {exc}")
            return []

    def is_available(self) -> bool:
        """Return True if Wazuh Manager is reachable and authentication succeeds."""
        return self._available

    # ── Private methods ───────────────────────────────────────────────────────

    def _check_availability(self) -> bool:
        """Try to authenticate to confirm Wazuh is reachable."""
        if not settings.wazuh_url or not settings.wazuh_user:
            logger.warning("WazuhAgent: WAZUH_URL or WAZUH_USER not set in .env")
            return False
        try:
            self._get_token()
            logger.info(f"WazuhAgent connected to {self._base_url}")
            return True
        except Exception as exc:
            logger.warning(f"WazuhAgent: not reachable — {exc}")
            return False

    def _get_token(self) -> str:
        """
        Return the cached JWT, or authenticate if we don't have one.

        Uses HTTP Basic auth on the /security/user/authenticate endpoint.
        The returned JWT is cached in self._token for reuse.

        Returns:
            JWT string.

        Raises:
            requests.RequestException: If authentication fails.
        """
        if self._token:
            return self._token

        response = requests.post(
            f"{self._base_url}/security/user/authenticate",
            auth=(settings.wazuh_user, settings.wazuh_pass),
            verify=False,
            timeout=10,
        )
        response.raise_for_status()

        token_data = response.json()
        self._token = token_data["data"]["token"]
        logger.debug("WazuhAgent: JWT obtained")
        return self._token

    def _normalise(self, raw: dict) -> Alert:
        """
        Convert a raw Wazuh alert dict to our Alert Pydantic model.

        Wazuh alerts have a nested structure. We extract the relevant fields
        and map Wazuh-specific values (rule level) to our standard schema.

        Args:
            raw: Raw Wazuh alert dict from the API response.

        Returns:
            Validated Alert object.
        """
        source = raw.get("_source", raw)   # handle both indexed and direct formats
        rule = source.get("rule", {})
        agent = source.get("agent", {})

        # Extract rule level (integer 1–15) and map to severity
        level = int(rule.get("level", 1))
        severity = _map_level(level)

        # MITRE technique IDs are nested under rule.mitre.technique
        mitre = rule.get("mitre", {})
        techniques = mitre.get("technique", [])
        if isinstance(techniques, str):
            techniques = [techniques]

        # Build a human-readable summary including the host name
        host = agent.get("name", "unknown-host")
        description = rule.get("description", "No description")
        summary = f"[{host}] {description}"[:500]

        # Parse timestamp — Wazuh uses ISO 8601
        ts_str = source.get("@timestamp", source.get("timestamp", ""))
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            ts = datetime.now(timezone.utc)

        return Alert(
            id=raw.get("_id") or str(uuid.uuid4()),
            source="wazuh",
            severity=severity,
            timestamp=ts,
            raw_log=source,
            summary=summary,
            tags=techniques,
        )
