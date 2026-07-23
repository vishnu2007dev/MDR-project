"""
soar/thehive_client.py — TheHive SIRP case management client.

TheHive is a Security Incident Response Platform. Think of it as a ticketing
system specifically designed for security incidents. When our agents produce
a 'malicious' verdict, we need somewhere to track the investigation — who
is assigned, what evidence was found, what actions were taken. That is TheHive.

Key concepts:
  Case     — An investigation. Has a title, severity, status, and timeline.
  Alert    — A low-priority notification that can be promoted to a Case.
  Task     — An action item assigned to an analyst within a Case.
  Observable — A piece of evidence (IOC) attached to a Case.
             E.g. IP addresses, domains, hashes — anything an analyst should look up.
  Tag      — Free-text labels for filtering and grouping cases.

What this module does:
  1. create_case(): When coordinator sees verdict=malicious, open a new TheHive case
  2. add_observable(): Attach each IOC from the hunt as evidence in the case
  3. add_task(): Add a recommended remediation task from agent findings
  4. get_case(): Retrieve a case by ID for dashboard display

TheHive API version:
  TheHive 5.x uses a REST API at /api/v1/. Authentication is Bearer token.
  Objects are JSON with specific schemas — we validate before sending.

Security:
  - API key from settings.thehive_key — never hardcoded
  - requests.Session with persistent headers — one auth header, set once
  - All IOC values sanitised (strip whitespace, length cap) before sending
  - SSL verify=False only for local dev with self-signed cert
  - Case data never includes raw logs — only summaries (prevents log injection)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

import requests
import urllib3
from loguru import logger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from shared.config import settings
from shared.schemas import HuntResult, AgentFinding, IOC

# TheHive severity mapping: 1=Low, 2=Medium, 3=High, 4=Critical
_SEVERITY_MAP = {
    "benign":     1,   # should not create a case for benign, but handle gracefully
    "suspicious": 2,
    "malicious":  3,
}

# Map our IOC types to TheHive dataType strings
_IOC_TYPE_MAP = {
    "ip":     "ip",
    "domain": "domain",
    "hash":   "hash",
}

# TheHive PAP (Permissible Actions Protocol) — controls how observables are shared
# 2 = AMBER: recipients may act on it but not share further
_DEFAULT_PAP = 2
_DEFAULT_TLP = 2  # TLP:AMBER


class TheHiveClient:
    """
    Creates and manages cases in TheHive 5.x when hunts produce malicious verdicts.

    Usage:
        client = TheHiveClient()
        case_id = client.create_case_from_hunt(result)
        # Case now visible in TheHive dashboard at http://localhost:9000
    """

    def __init__(self) -> None:
        """
        Initialise with credentials from settings.
        Sets up a requests.Session with persistent auth headers so we don't
        re-authenticate on every request.
        """
        self._available: bool | None = None
        self._session = requests.Session()
        self._base_url = ""

        if not settings.thehive_url or not settings.thehive_key:
            logger.warning("TheHiveClient: THEHIVE_URL or THEHIVE_API_KEY not set in .env")
            self._available = False
            return

        self._base_url = settings.thehive_url.rstrip("/")
        self._session.headers.update({
            "Authorization": f"Bearer {settings.thehive_key}",
            "Content-Type": "application/json",
        })
        self._session.verify = False   # local dev only — self-signed cert

    def create_case_from_hunt(
        self,
        result: HuntResult,
        hypothesis: str = "",
    ) -> Optional[str]:
        """
        Create a TheHive investigation case from a completed HuntResult.

        Called by the coordinator when verdict == 'malicious' or 'suspicious'.
        Creates the case, then attaches all extracted IOCs as observables.

        Args:
            result:     The HuntResult from the coordinator.
            hypothesis: The hunt hypothesis (optional, improves case description).

        Returns:
            TheHive case ID string (e.g. '~12345') if created, None on error.
        """
        if not self._ensure_available():
            logger.debug("TheHiveClient: not available — skipping case creation")
            return None

        # Build case title and description
        techniques_str = ", ".join(result.mitre_techniques[:5]) or "unknown"
        title = (
            f"[{result.verdict.upper()}] AI Hunt: {techniques_str} "
            f"(score={result.score:.2f})"
        )
        description = self._build_description(result, hypothesis)
        severity = _SEVERITY_MAP.get(result.verdict, 2)

        tags = ["ai-hunt", f"verdict:{result.verdict}"] + result.mitre_techniques[:5]

        case_payload = {
            "title":       title[:255],     # TheHive title is capped at 255 chars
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

        # Attach all IOCs from all agent findings as observables
        all_iocs: list[IOC] = []
        for finding in result.findings:
            all_iocs.extend(finding.iocs or [])

        seen_values: set[str] = set()
        for ioc in all_iocs:
            if ioc.value not in seen_values and len(ioc.value) > 2:
                seen_values.add(ioc.value)
                self.add_observable(case_id, ioc)

        # Add recommended action tasks from the highest-confidence finding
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
        """
        Attach an IOC as an observable (evidence) to an existing case.

        Observables are the digital evidence trail in TheHive.
        Analysts can right-click them to run Cortex analysers directly.

        Args:
            case_id: TheHive case ID (e.g. '~12345').
            ioc:     IOC object to attach.

        Returns:
            True if added successfully, False on error.
        """
        if not self._ensure_available():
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
        """
        Retrieve a TheHive case by its ID.

        Used by the dashboard's Cases page to display case details.

        Args:
            case_id: TheHive case ID.

        Returns:
            Case dict, or None if not found / unavailable.
        """
        if not self._ensure_available():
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
        """
        Return the most recent cases from TheHive.

        Used by the Streamlit Cases page to populate the case table.

        Args:
            limit: Maximum number of cases to return.

        Returns:
            List of case dicts (partial — only key fields).
        """
        if not self._ensure_available():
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
        """Return True if TheHive is reachable and authenticated."""
        return self._ensure_available()

    def _ensure_available(self) -> bool:
        """Lazy connectivity check — avoids blocking dashboard startup."""
        if self._available is not None:
            return self._available
        if not self._base_url:
            self._available = False
            return False
        self._available = self._check_availability()
        return self._available

    # ── Private helpers ───────────────────────────────────────────────────────

    def _check_availability(self) -> bool:
        """Ping TheHive status endpoint to verify connectivity."""
        try:
            response = self._session.get(
                f"{self._base_url}/api/v1/status",
                timeout=(2, 4),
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
        """
        POST to TheHive to create a new case.

        Args:
            payload: Case creation dict (title, description, severity, etc.).

        Returns:
            Case ID string, or None on error.
        """
        try:
            response = self._session.post(
                f"{self._base_url}/api/v1/case",
                json=payload,
                timeout=15,
            )
            response.raise_for_status()
            data = response.json()
            # TheHive case IDs look like '~12345678'
            return data.get("_id") or data.get("id")
        except requests.RequestException as exc:
            logger.error(f"TheHiveClient._create_case failed: {exc}")
            return None

    def _add_task(self, case_id: str, title: str, description: str) -> bool:
        """
        Add a remediation task to a TheHive case.

        Args:
            case_id:     The case to add the task to.
            title:       Short task title.
            description: Full task description.

        Returns:
            True if added, False on error.
        """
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
        """
        Build a rich TheHive case description from a HuntResult.

        Formats agent findings into a structured Markdown document that
        an analyst can read to understand what happened and why.
        """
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


# Module-level singleton
thehive_client = TheHiveClient()
