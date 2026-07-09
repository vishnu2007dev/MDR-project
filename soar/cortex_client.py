# sruthi and vishnu
from __future__ import annotations
import time
import requests
from loguru import logger
from shared.config import settings
from shared.schemas import IOC
_IOC_TO_CORTEX_TYPE = {
    "ip":     "ip",
    "domain": "domain",
    "hash":   "hash",
}
_JOB_TIMEOUT_S = 45
_PREFERRED_ANALYZERS = {
    "ip":     ["AbuseIPDB_1_0", "Shodan_InfoIP_1_0", "CIRCL_PassiveDNS_2_0"],
    "domain": ["CIRCL_PassiveDNS_2_0", "DomainTools_1_0"],
    "hash":   ["VirusTotal_GetReport_3_0", "CIRCL_HASHLOOKUP_1_0"],
}
class CortexClient:
    def __init__(self) -> None:
        self._base_url = settings.cortex_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {settings.cortex_key}",
            "Content-Type": "application/json",
        }
        self._available = self._check_availability()
    def enrich_ioc(self, ioc: IOC) -> str:
        if not self._available:
            return ""
        cortex_type = _IOC_TO_CORTEX_TYPE.get(ioc.type, "ip")
        analyzer_id = self._pick_analyzer(cortex_type)
        if not analyzer_id:
            logger.warning(f"CortexClient: no analyzer available for type '{cortex_type}'")
            return ""
        try:
            job_id = self._submit_job(ioc.value, cortex_type, analyzer_id)
            if not job_id:
                return ""
            result = self._wait_for_result(job_id)
            if not result:
                return ""
            return self._format_result(ioc.value, analyzer_id, result)
        except Exception as exc:
            logger.error(f"CortexClient.enrich_ioc failed for '{ioc.value}': {exc}")
            return ""
    def enrich_iocs(self, iocs: list[IOC]) -> str:
        if not iocs or not self._available:
            return ""
        lines = ["Cortex Analyzer Results:"]
        enriched = 0
            result = self.enrich_ioc(ioc)
            if result:
                lines.append(f"  {result}")
                enriched += 1
        return "\n".join(lines) if enriched > 0 else ""
    def _check_availability(self) -> bool:
        if not settings.cortex_url or not settings.cortex_key:
            logger.warning("CortexClient: CORTEX_URL or CORTEX_API_KEY not set")
            return False
        try:
            response = requests.get(
                f"{self._base_url}/api/status",
                headers=self._headers,
                timeout=5,
                verify=False,
            )
            available = response.status_code == 200
            if available:
                logger.info(f"CortexClient connected to {self._base_url}")
            else:
                logger.warning(f"CortexClient: Cortex returned {response.status_code}")
            return available
        except requests.RequestException as exc:
            logger.warning(f"CortexClient: Cortex not reachable — {exc}")
            return False
    def _pick_analyzer(self, cortex_type: str) -> str | None:
        try:
            response = requests.get(
                f"{self._base_url}/api/analyzer/type/{cortex_type}",
                headers=self._headers,
                timeout=10,
                verify=False,
            )
            response.raise_for_status()
            analyzers = response.json()
            if not analyzers:
                return None
            available_names = {a["name"]: a["id"] for a in analyzers}
            for preferred in _PREFERRED_ANALYZERS.get(cortex_type, []):
                if preferred in available_names:
                    return available_names[preferred]
            return analyzers[0]["id"]
        except Exception as exc:
            logger.error(f"CortexClient._pick_analyzer failed: {exc}")
            return None
    def _submit_job(self, value: str, cortex_type: str, analyzer_id: str) -> str | None:
        try:
            payload = {
                "data":       value,
                "dataType":   cortex_type,
                "message":    "SOC threat hunt automated enrichment",
            }
            response = requests.post(
                f"{self._base_url}/api/analyzer/{analyzer_id}/run",
                headers=self._headers,
                json=payload,
                timeout=15,
                verify=False,
            )
            response.raise_for_status()
            job_data = response.json()
            job_id = job_data.get("id") or job_data.get("_id")
            logger.debug(f"CortexClient: submitted job {job_id} for '{value}'")
            return job_id
        except Exception as exc:
            logger.error(f"CortexClient._submit_job failed: {exc}")
            return None
    def _wait_for_result(self, job_id: str) -> dict | None:
        deadline = time.time() + _JOB_TIMEOUT_S
        while time.time() < deadline:
            try:
                response = requests.get(
                    f"{self._base_url}/api/job/{job_id}",
                    headers=self._headers,
                    timeout=10,
                    verify=False,
                )
                response.raise_for_status()
                job = response.json()
                status = job.get("status", "")
                if status == "Success":
                    return job.get("report", {})
                if status in ("Failure", "Deleted"):
                    logger.warning(f"CortexClient: job {job_id} ended with status={status}")
                    return None
                time.sleep(poll_interval)
            except Exception as exc:
                logger.error(f"CortexClient._wait_for_result failed: {exc}")
                return None
        logger.warning(f"CortexClient: job {job_id} timed out after {_JOB_TIMEOUT_S}s")
        return None
    def _format_result(self, value: str, analyzer_id: str, report: dict) -> str:
        summary = (
            report.get("summary", {}).get("results", [{}])[0].get("value", "")
            if "summary" in report else ""
        )
        taxonomies = report.get("summary", {}).get("taxonomies", [])
        if taxonomies:
            first = taxonomies[0]
            summary = f"Level={first.get('level','?')} Value={first.get('value','?')}"
        if not summary:
            summary = "Analysis completed — no summary available"
        summary = str(summary)[:300]
        return f"Cortex [{analyzer_id}] for '{value}': {summary}"
    def is_available(self) -> bool:
        return self._available
cortex_client = CortexClient()
