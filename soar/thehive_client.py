# sruthi and vishnu
from __future__ import annotations
from datetime import datetime, timezone
from typing import Optional
import requests
import urllib3
from loguru import logger
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from shared.config import settings
from shared.schemas import HuntResult, AgentFinding, IOC
_SEVERITY_MAP = {
    "suspicious": 2,
    "malicious":  3,
}
_IOC_TYPE_MAP = {
    "ip":     "ip",
    "domain": "domain",
    "hash":   "hash",
}
_DEFAULT_PAP = 2
class TheHiveClient:
    def __init__(self) -> None:
        self._available = False
        self._session = requests.Session()
        self._base_url = ""
        if not settings.thehive_url or not settings.thehive_key:
            logger.warning("TheHiveClient: THEHIVE_URL or THEHIVE_API_KEY not set in .env")
            return
        self._base_url = settings.thehive_url.rstrip("/")
        self._session.headers.update({
            "Authorization": f"Bearer {settings.thehive_key}",
            "Content-Type": "application/json",
        })
        self._available = self._check_availability()
    def create_case_from_hunt(
        self,
        result: HuntResult,
        hypothesis: str = "",
    ) -> Optional[str]:
        if not self._available:
            logger.debug("TheHiveClient: not available — skipping case creation")
            return None
        techniques_str = ", ".join(result.mitre_techniques[:5]) or "unknown"
        title = (
            f"[{result.verdict.upper()}] AI Hunt: {techniques_str} "
            f"(score={result.score:.2f})"
        )
        description = self._build_description(result, hypothesis)
        severity = _SEVERITY_MAP.get(result.verdict, 2)
        tags = ["ai-hunt", f"verdict:{result.verdict}"] + result.mitre_techniques[:5]
        case_payload = {
            "description": description[:5000],
            "severity":    severity,
            "tlp":         _DEFAULT_TLP,
            "pap":         _DEFAULT_PAP,
            "tags":        tags,
            "status":      "New",
        }
        case_id = self._create_case(case_payload)
        if not case_id:
            return None
        all_iocs: list[IOC] = []
        for finding in result.findings:
            all_iocs.extend(finding.iocs or [])
        seen_values: set[str] = set()
        for ioc in all_iocs:
            if ioc.value not in seen_values and len(ioc.value) > 2:
                seen_values.add(ioc.value)
                self.add_observable(case_id, ioc)
        if result.findings:
            best_finding = max(result.findings, key=lambda f: f.confidence)
            if best_finding.recommended_action:
                self._add_task(
                    case_id,
                    title="Recommended action",
                    description=best_finding.recommended_action[:1000],
                )
        logger.info(
            f"TheHiveClient: case created '{case_id}' "
            f"verdict={result.verdict} techniques={result.mitre_techniques}"
        )
        return case_id
    def add_observable(self, case_id: str, ioc: IOC) -> bool:
        if not self._available:
            return False
        data_type = _IOC_TYPE_MAP.get(ioc.type, "other")
        value = str(ioc.value).strip()[:512]
        payload = {
            "dataType":  data_type,
            "data":      value,
            "tlp":       _DEFAULT_TLP,
            "pap":       _DEFAULT_PAP,
            "message":   f"Extracted by AI agent — confidence={ioc.confidence:.2f}",
            "tags":      [f"source:{ioc.source}", "ai-extracted"],
        }
        try:
            response = self._session.post(
                f"{self._base_url}/api/v1/case/{case_id}/observable",
                json=payload,
                timeout=10,
            )
            response.raise_for_status()
            return True
        except requests.RequestException as exc:
            logger.error(f"TheHiveClient.add_observable failed for {value}: {exc}")
            return False
    def get_case(self, case_id: str) -> Optional[dict]:
        if not self._available:
            return None
        try:
            response = self._session.get(
                f"{self._base_url}/api/v1/case/{case_id}",
                timeout=10,
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            logger.error(f"TheHiveClient.get_case failed for {case_id}: {exc}")
            return None
    def list_recent_cases(self, limit: int = 20) -> list[dict]:
        if not self._available:
            return []
        try:
            query = {
                "query": [
                    {"_name": "listCase"},
                    {"_name": "sort", "_fields": [{"_createdAt": "desc"}]},
                    {"_name": "page", "from": 0, "to": limit},
                ]
            }
            response = self._session.post(
                f"{self._base_url}/api/v1/query",
                json=query,
                timeout=15,
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            logger.error(f"TheHiveClient.list_recent_cases failed: {exc}")
            return []
    def is_available(self) -> bool:
        return self._available
    def _check_availability(self) -> bool:
        try:
            response = self._session.get(
                f"{self._base_url}/api/v1/status",
                timeout=5,
            )
            ok = response.status_code == 200
            if ok:
                logger.info(f"TheHiveClient connected to {self._base_url}")
            else:
                logger.warning(
                    f"TheHiveClient: {self._base_url} returned {response.status_code}"
                )
            return ok
        except requests.RequestException as exc:
            logger.warning(f"TheHiveClient: not reachable — {exc}")
            return False
    def _create_case(self, payload: dict) -> Optional[str]:
        try:
            response = self._session.post(
                f"{self._base_url}/api/v1/case",
                json=payload,
                timeout=15,
            )
            response.raise_for_status()
            data = response.json()
            return data.get("_id") or data.get("id")
        except requests.RequestException as exc:
            logger.error(f"TheHiveClient._create_case failed: {exc}")
            return None
    def _add_task(self, case_id: str, title: str, description: str) -> bool:
        try:
            response = self._session.post(
                f"{self._base_url}/api/v1/case/{case_id}/task",
                json={"title": title[:100], "description": description, "status": "Waiting"},
                timeout=10,
            )
            response.raise_for_status()
            return True
        except requests.RequestException as exc:
            logger.error(f"TheHiveClient._add_task failed: {exc}")
            return False
    @staticmethod
    def _build_description(result: HuntResult, hypothesis: str) -> str:
        lines = [
            "## AI-Powered Threat Hunt Result",
            "",
            f"**Verdict:** {result.verdict.upper()}  ",
            f"**Confidence Score:** {result.score:.3f}  ",
            f"**Hunt ID:** {result.hunt_id}  ",
            f"**Timestamp:** {result.timestamp.isoformat()}  ",
        ]
        if hypothesis:
            lines += [f"**Hypothesis:** {hypothesis}  ", ""]
        if result.mitre_techniques:
            lines += [
                "## MITRE ATT&CK Techniques",
                ", ".join(result.mitre_techniques),
                "",
            ]
        lines.append("## Agent Findings")
        for finding in result.findings:
            lines += [
                f"### {finding.agent_name.title()} Agent",
                f"- **Confidence:** {finding.confidence:.2f}",
                f"- **Technique:** {finding.mitre_technique}",
                f"- **Summary:** {finding.summary[:500]}",
                f"- **Recommended:** {finding.recommended_action[:300]}",
                "",
            ]
        return "\n".join(lines)
thehive_client = TheHiveClient()
