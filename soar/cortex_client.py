"""
soar/cortex_client.py — Cortex IOC enrichment client.

Cortex is an automated observable analysis platform. Given an IOC (IP,
domain, hash), it runs one or more "analyzers" — small Docker containers
that query external services (VirusTotal, Shodan, AbuseIPDB, etc.) and
return structured JSON reports.

How Cortex works:
  1. You submit a job: {"data": "185.220.101.47", "dataType": "ip", "analyzerId": "..."}
  2. Cortex runs the analyzer Docker container
  3. You poll for the result (async — typically takes 5–30 seconds)
  4. The result JSON contains the enrichment data

What this module does:
  - Lists available analyzers for each IOC type
  - Submits analysis jobs for incoming IOCs
  - Polls for results with a timeout
  - Returns a context string for the Intel Agent

Security:
  - Cortex API key from settings.cortex_key (never hardcoded)
  - requests.get() with explicit timeout prevents indefinite hangs
  - Analysis results are capped before being injected into LLM prompts
"""

from __future__ import annotations

import time
import requests
from loguru import logger

from shared.config import settings
from shared.schemas import IOC

# Map our IOC types to Cortex data type strings
_IOC_TO_CORTEX_TYPE = {
    "ip":     "ip",
    "domain": "domain",
    "hash":   "hash",
}

# How long to wait for an analysis job to complete (seconds)
_JOB_TIMEOUT_S = 45

# Preferred analyzer names — we try these first, then fall back to whatever
# is available. CIRCL analyzers are the most reliable free options.
_PREFERRED_ANALYZERS = {
    "ip":     ["AbuseIPDB_1_0", "Shodan_InfoIP_1_0", "CIRCL_PassiveDNS_2_0"],
    "domain": ["CIRCL_PassiveDNS_2_0", "DomainTools_1_0"],
    "hash":   ["VirusTotal_GetReport_3_0", "CIRCL_HASHLOOKUP_1_0"],
}


class CortexClient:
    """
    Submits IOC analysis jobs to Cortex and collects enrichment results.

    Cortex is an async system — jobs are submitted, then polled. This client
    handles that polling loop internally with a configurable timeout.

    Usage:
        client = CortexClient()
        context = client.enrich_ioc(ioc)
    """

    def __init__(self) -> None:
        """Initialise with credentials from settings."""
        self._base_url = settings.cortex_url.rstrip("/") if settings.cortex_url else ""
        self._headers = {
            "Authorization": f"Bearer {settings.cortex_key}",
            "Content-Type": "application/json",
        }
        self._available: bool | None = None

    def enrich_ioc(self, ioc: IOC) -> str:
        """
        Run the best available Cortex analyzer on an IOC and return results.

        Tries preferred analyzers first (e.g. AbuseIPDB for IPs). If none
        are installed, falls back to the first available analyzer for that type.

        Args:
            ioc: The IOC object to analyse.

        Returns:
            A formatted string with enrichment findings, or empty string
            if Cortex is unavailable or analysis fails.
        """
        if not self._ensure_available():
            return ""

        cortex_type = _IOC_TO_CORTEX_TYPE.get(ioc.type, "ip")

        # Find the best available analyzer for this IOC type
        analyzer_id = self._pick_analyzer(cortex_type)
        if not analyzer_id:
            logger.warning(f"CortexClient: no analyzer available for type '{cortex_type}'")
            return ""

        try:
            # Submit the analysis job
            job_id = self._submit_job(ioc.value, cortex_type, analyzer_id)
            if not job_id:
                return ""

            # Poll for result
            result = self._wait_for_result(job_id)
            if not result:
                return ""

            return self._format_result(ioc.value, analyzer_id, result)

        except Exception as exc:
            logger.error(f"CortexClient.enrich_ioc failed for '{ioc.value}': {exc}")
            return ""

    def enrich_iocs(self, iocs: list[IOC]) -> str:
        """
        Enrich multiple IOCs and concatenate their context strings.

        Caps at 3 IOCs to stay within Cortex rate limits and
        keep the enrichment context concise.

        Args:
            iocs: List of IOC objects to enrich.

        Returns:
            Combined context string, or empty string if nothing enriched.
        """
        if not iocs or not self._ensure_available():
            return ""

        lines = ["Cortex Analyzer Results:"]
        enriched = 0

        for ioc in iocs[:3]:   # max 3 to stay within rate limits
            result = self.enrich_ioc(ioc)
            if result:
                lines.append(f"  {result}")
                enriched += 1

        return "\n".join(lines) if enriched > 0 else ""

    # ── Private methods ───────────────────────────────────────────────────────

    def _check_availability(self) -> bool:
        """Ping Cortex API to check if it's reachable."""
        if not settings.cortex_url or not settings.cortex_key:
            logger.warning("CortexClient: CORTEX_URL or CORTEX_API_KEY not set")
            return False
        try:
            response = requests.get(
                f"{self._base_url}/api/status",
                headers=self._headers,
                timeout=(2, 4),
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
        """
        Find the best available analyzer for a given data type.

        Queries /api/analyzer for installed analyzers, then picks from
        the preferred list. Falls back to the first available analyzer.

        Args:
            cortex_type: Cortex data type string ('ip', 'domain', 'hash').

        Returns:
            Analyzer ID string, or None if no analyzer is available.
        """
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

            # Try preferred analyzers first
            for preferred in _PREFERRED_ANALYZERS.get(cortex_type, []):
                if preferred in available_names:
                    return available_names[preferred]

            # Fall back to first available
            return analyzers[0]["id"]

        except Exception as exc:
            logger.error(f"CortexClient._pick_analyzer failed: {exc}")
            return None

    def _submit_job(self, value: str, cortex_type: str, analyzer_id: str) -> str | None:
        """
        Submit an analysis job to Cortex.

        Args:
            value:       The IOC value to analyse.
            cortex_type: Cortex data type string.
            analyzer_id: The analyzer ID to use.

        Returns:
            Job ID string if submitted successfully, None on error.
        """
        try:
            payload = {
                "data":       value,
                "dataType":   cortex_type,
                "tlp":        2,    # TLP:AMBER — restrict sharing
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
        """
        Poll Cortex until the analysis job completes or times out.

        Args:
            job_id: The job ID returned by _submit_job.

        Returns:
            The job result dict, or None if timed out / failed.
        """
        deadline = time.time() + _JOB_TIMEOUT_S
        poll_interval = 3  # seconds between polls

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

                # Still running — wait and poll again
                time.sleep(poll_interval)

            except Exception as exc:
                logger.error(f"CortexClient._wait_for_result failed: {exc}")
                return None

        logger.warning(f"CortexClient: job {job_id} timed out after {_JOB_TIMEOUT_S}s")
        return None

    def _format_result(self, value: str, analyzer_id: str, report: dict) -> str:
        """
        Convert a Cortex analysis report into a concise context string.

        Only extracts the most relevant summary fields to keep the LLM
        context short. Full reports can be hundreds of lines.

        Args:
            value:       The IOC that was analysed.
            analyzer_id: Which analyzer ran.
            report:      The raw Cortex report dict.

        Returns:
            A one or two sentence summary string.
        """
        # Try to extract a meaningful summary from the report
        summary = (
            report.get("summary", {}).get("results", [{}])[0].get("value", "")
            if "summary" in report else ""
        )

        # Fallback: check taxonomies for a verdict
        taxonomies = report.get("summary", {}).get("taxonomies", [])
        if taxonomies:
            first = taxonomies[0]
            summary = f"Level={first.get('level','?')} Value={first.get('value','?')}"

        if not summary:
            summary = "Analysis completed — no summary available"

        # Cap to prevent context overflow
        summary = str(summary)[:300]

        return f"Cortex [{analyzer_id}] for '{value}': {summary}"

    def is_available(self) -> bool:
        """Return True if Cortex is reachable."""
        return self._ensure_available()

    def _ensure_available(self) -> bool:
        if self._available is not None:
            return self._available
        if not settings.cortex_url or not settings.cortex_key:
            self._available = False
            return False
        self._available = self._check_availability()
        return self._available


# Module-level singleton
cortex_client = CortexClient()
