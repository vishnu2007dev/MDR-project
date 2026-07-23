"""
soar/iris_client.py — DFIR-IRIS case management client.

DFIR-IRIS is an open-source incident response platform. When hunts produce
a malicious or suspicious verdict, this client opens a case and attaches IOCs
so analysts can track the investigation in the IRIS UI.

API reference (IRIS v2.4.x):
  GET  /api/ping                  — health check
  GET  /manage/cases/list         — list cases
  POST /manage/cases/add          — create case
  GET  /manage/cases/{case_id}    — fetch case
  POST /case/ioc/add?cid={id}     — add IOC to case
"""

from __future__ import annotations

from typing import Optional

import requests
import urllib3
from loguru import logger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from shared.config import iris_api_key, iris_customer_id, iris_url, iris_verify_ssl
from shared.schemas import HuntResult, IOC

_DEFAULT_TLP = 2  # TLP:AMBER

# Fallback IOC type IDs for a stock IRIS install (resolved dynamically when possible)
_DEFAULT_IOC_TYPES: dict[str, int] = {
    "domain": 20,
    "ip-dst": 77,
    "ip-src": 79,
    "sha256": 113,
    "md5": 90,
}


class IrisClient:
    """
    Creates and manages DFIR-IRIS cases when hunts produce malicious verdicts.

    Usage:
        client = IrisClient()
        case_id = client.create_case_from_hunt(result)
    """

    def __init__(self) -> None:
        self._available: bool | None = None
        self._session = requests.Session()
        self._base_url = ""
        self._ioc_types: dict[str, int] | None = None

        url = iris_url()
        api_key = iris_api_key()
        if not url or not api_key:
            logger.warning("IrisClient: IRIS_URL or IRIS_API_KEY not set in .env")
            self._available = False
            return

        self._base_url = url.rstrip("/")
        self._session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        })
        self._session.verify = iris_verify_ssl()

    def create_case_from_hunt(
        self,
        result: HuntResult,
        hypothesis: str = "",
    ) -> Optional[str]:
        """
        Create an IRIS investigation case from a completed HuntResult.

        Returns:
            IRIS case ID string (e.g. '4') if created, None on error.
        """
        if not self._ensure_available():
            logger.debug("IrisClient: not available — skipping case creation")
            return None

        techniques_str = ", ".join(result.mitre_techniques[:5]) or "unknown"
        case_name = (
            f"[{result.verdict.upper()}] AI Hunt: {techniques_str} "
            f"(score={result.score:.2f})"
        )
        description = self._build_description(result, hypothesis)

        case_id = self._create_case(
            name=case_name[:255],
            description=description[:8000],
            soc_id=result.hunt_id[:128],
        )
        if not case_id:
            return None

        all_iocs: list[IOC] = []
        for finding in result.findings:
            all_iocs.extend(finding.iocs or [])

        seen_values: set[str] = set()
        for ioc in all_iocs:
            if ioc.value not in seen_values and len(ioc.value) > 2:
                seen_values.add(ioc.value)
                self.add_ioc(case_id, ioc)

        logger.info(
            f"IrisClient: case created '{case_id}' "
            f"verdict={result.verdict} techniques={result.mitre_techniques}"
        )
        return case_id

    def add_ioc(self, case_id: str, ioc: IOC) -> bool:
        """Attach an IOC to an existing IRIS case."""
        if not self._ensure_available():
            return False

        type_id = self._resolve_ioc_type_id(ioc)
        if type_id is None:
            logger.warning(f"IrisClient: unknown IOC type '{ioc.type}' for {ioc.value}")
            return False

        value = str(ioc.value).strip()[:512]
        payload = {
            "ioc_type_id": type_id,
            "ioc_tlp_id": _DEFAULT_TLP,
            "ioc_value": value,
            "ioc_description": (
                f"Extracted by AI agent — confidence={ioc.confidence:.2f}, "
                f"source={ioc.source}"
            )[:500],
            "ioc_tags": f"source:{ioc.source},ai-extracted",
        }

        try:
            response = self._session.post(
                f"{self._base_url}/case/ioc/add",
                params={"cid": case_id},
                json=payload,
                timeout=10,
            )
            response.raise_for_status()
            return True
        except requests.RequestException as exc:
            logger.error(f"IrisClient.add_ioc failed for {value}: {exc}")
            return False

    def get_case(self, case_id: str) -> Optional[dict]:
        """Retrieve an IRIS case by numeric ID."""
        if not self._ensure_available():
            return None
        try:
            response = self._session.get(
                f"{self._base_url}/manage/cases/{case_id}",
                timeout=10,
            )
            response.raise_for_status()
            data = response.json()
            return data.get("data") if isinstance(data, dict) else None
        except requests.RequestException as exc:
            logger.error(f"IrisClient.get_case failed for {case_id}: {exc}")
            return None

    def list_recent_cases(self, limit: int = 20) -> list[dict]:
        """
        Return recent IRIS cases normalised for the dashboard UI.

        Each dict includes: _id, title, status, severity, tags, _createdAt
        """
        if not self._ensure_available():
            return []
        try:
            response = self._session.get(
                f"{self._base_url}/manage/cases/list",
                timeout=15,
            )
            response.raise_for_status()
            payload = response.json()
            cases = payload.get("data") or []
            normalised: list[dict] = []
            for case in cases[:limit]:
                closed = bool(case.get("case_close_date"))
                normalised.append({
                    "_id": str(case.get("case_id", "")),
                    "title": case.get("case_name", ""),
                    "status": case.get("state_name") or ("Closed" if closed else "Open"),
                    "severity": case.get("access_level", 0),
                    "tags": [case.get("case_soc_id", "")] if case.get("case_soc_id") else [],
                    "_createdAt": case.get("case_open_date", ""),
                    "owner": case.get("owner", ""),
                })
            return normalised
        except requests.RequestException as exc:
            logger.error(f"IrisClient.list_recent_cases failed: {exc}")
            return []

    def is_available(self) -> bool:
        """Return True if IRIS is reachable and authenticated."""
        return self._ensure_available()

    @property
    def ui_url(self) -> str:
        """Base URL for linking to the IRIS web UI."""
        return self._base_url or iris_url().rstrip("/")

    def _ensure_available(self) -> bool:
        if self._available is not None:
            return self._available
        if not self._base_url:
            self._available = False
            return False
        self._available = self._check_availability()
        return self._available

    def _check_availability(self) -> bool:
        try:
            response = self._session.get(
                f"{self._base_url}/api/ping",
                timeout=(2, 4),
            )
            ok = response.status_code == 200
            if ok:
                logger.info(f"IrisClient connected to {self._base_url}")
            else:
                logger.warning(
                    f"IrisClient: {self._base_url} returned {response.status_code}"
                )
            return ok
        except requests.RequestException as exc:
            logger.warning(f"IrisClient: not reachable — {exc}")
            return False

    def _create_case(self, name: str, description: str, soc_id: str) -> Optional[str]:
        payload = {
            "case_customer": iris_customer_id(),
            "case_name": name,
            "case_description": description,
            "case_soc_id": soc_id,
        }
        try:
            response = self._session.post(
                f"{self._base_url}/manage/cases/add",
                json=payload,
                timeout=15,
            )
            response.raise_for_status()
            data = response.json()
            case = data.get("data") or {}
            case_id = case.get("case_id")
            return str(case_id) if case_id is not None else None
        except requests.RequestException as exc:
            logger.error(f"IrisClient._create_case failed: {exc}")
            return None

    def _load_ioc_types(self) -> dict[str, int]:
        if self._ioc_types is not None:
            return self._ioc_types
        try:
            response = self._session.get(
                f"{self._base_url}/manage/ioc-types/list",
                timeout=10,
            )
            response.raise_for_status()
            types = response.json().get("data") or []
            self._ioc_types = {
                t["type_name"]: t["type_id"]
                for t in types
                if t.get("type_name") and t.get("type_id") is not None
            }
        except requests.RequestException as exc:
            logger.warning(f"IrisClient: could not load IOC types — {exc}")
            self._ioc_types = dict(_DEFAULT_IOC_TYPES)
        return self._ioc_types

    def _resolve_ioc_type_id(self, ioc: IOC) -> Optional[int]:
        types = self._load_ioc_types()
        if ioc.type == "domain":
            return types.get("domain", _DEFAULT_IOC_TYPES["domain"])
        if ioc.type == "ip":
            return types.get("ip-dst", _DEFAULT_IOC_TYPES["ip-dst"])
        if ioc.type == "hash":
            value = str(ioc.value).strip()
            if len(value) == 32:
                return types.get("md5", _DEFAULT_IOC_TYPES["md5"])
            return types.get("sha256", _DEFAULT_IOC_TYPES["sha256"])
        return types.get(ioc.type)

    @staticmethod
    def _build_description(result: HuntResult, hypothesis: str) -> str:
        lines = [
            "## AI-Powered Threat Hunt Result",
            "",
            f"**Verdict:** {result.verdict.upper()}",
            f"**Confidence Score:** {result.score:.3f}",
            f"**Hunt ID:** {result.hunt_id}",
            f"**Timestamp:** {result.timestamp.isoformat()}",
        ]
        if hypothesis:
            lines += [f"**Hypothesis:** {hypothesis}", ""]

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


iris_client = IrisClient()
