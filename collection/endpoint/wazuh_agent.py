# sruthi and vishnu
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
_LEVEL_TO_SEVERITY = {
    range(1,  6):  "low",
    range(6,  12): "medium",
    range(12, 15): "high",
    range(15, 16): "critical",
}
def _map_level(level: int) -> str:
    for level_range, severity in _LEVEL_TO_SEVERITY.items():
        if level in level_range:
            return severity
class WazuhAgent:
    def __init__(self) -> None:
        self._token: Optional[str] = None
        self._base_url = settings.wazuh_url.rstrip("/")
        self._available = self._check_availability()
    def get_alerts(self, limit: int = 50, min_level: int = 3) -> list[Alert]:
        if not self._available:
            logger.debug("WazuhAgent: not available — returning empty alert list")
            return []
        try:
            token = self._get_token()
            headers = {"Authorization": f"Bearer {token}"}
            params = {
                "limit":    min(limit, 500),
                "q":        f"rule.level>={min_level}",
            }
            response = requests.get(
                f"{self._base_url}/alerts",
                headers=headers,
                params=params,
                verify=False,
                timeout=15,
            )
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
        return self._available
    def _check_availability(self) -> bool:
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
        rule = source.get("rule", {})
        agent = source.get("agent", {})
        level = int(rule.get("level", 1))
        severity = _map_level(level)
        mitre = rule.get("mitre", {})
        techniques = mitre.get("technique", [])
        if isinstance(techniques, str):
            techniques = [techniques]
        host = agent.get("name", "unknown-host")
        description = rule.get("description", "No description")
        summary = f"[{host}] {description}"[:500]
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
