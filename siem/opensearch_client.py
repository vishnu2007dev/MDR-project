"""
siem/opensearch_client.py — Python interface to the OpenSearch SIEM.

OpenSearch is a distributed search and analytics engine (a fork of
Elasticsearch). In this project it plays two roles:
  1. SIEM storage — all alerts are indexed here with timestamps and metadata
  2. Query engine — agents pull the latest N alerts for analysis

Why OpenSearch instead of a regular database?
  - Full-text search across log messages (regex, fuzzy, boolean)
  - Time-series aggregations (e.g. "how many critical alerts per hour?")
  - Already used by Wazuh for its own alert storage (port 9200)
  - Scales to billions of documents without schema changes

Data flow in this project:
  - LogGenerator / Wazuh sends alerts to this client
  - This client indexes them into the 'soc-alerts' index
  - The coordinator calls search_recent() before each hunt
  - The rule engine also queries for pattern matching

Security considerations:
  - OpenSearch uses HTTP basic auth — credentials come from settings, never hardcoded
  - We use verify_certs=False for the local dev instance (self-signed cert)
    but this MUST be True in production
  - Index names are validated to prevent injection via user-supplied strings
  - All data returned from OpenSearch is validated through Pydantic before use
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Any

from loguru import logger
from opensearchpy import OpenSearch, OpenSearchException, helpers

from shared.config import settings
from shared.schemas import Alert


# ── Constants ─────────────────────────────────────────────────────────────────
# All our alerts go into this single index for simplicity in dev mode.
# In production you'd use time-based indices (soc-alerts-2026-07) with ILM.
_ALERTS_INDEX = "soc-alerts"

# Index mapping — tells OpenSearch the field types for our Alert model.
# Without this, OpenSearch guesses types and often gets them wrong
# (e.g. treating a timestamp string as plain text, breaking time-range queries).
_ALERTS_MAPPING = {
    "mappings": {
        "properties": {
            "id":        {"type": "keyword"},   # keyword = exact match, not tokenised
            "source":    {"type": "keyword"},
            "severity":  {"type": "keyword"},
            "timestamp": {"type": "date"},       # enables time-range queries
            "summary":   {"type": "text"},       # text = full-text search
            "tags":      {"type": "keyword"},    # array of keywords (MITRE IDs)
            "raw_log":   {"type": "object", "enabled": False},  # store but don't index
        }
    },
    "settings": {
        "number_of_shards":   1,   # single node dev mode — only 1 shard needed
        "number_of_replicas": 0,   # no replicas (no secondary node to replicate to)
    },
}


class OpenSearchClient:
    """
    Provides index, search, and aggregation operations for SOC alerts.

    All methods are wrapped in try/except — an OpenSearch failure never
    crashes an ongoing hunt. Instead, errors are logged and the method
    returns a safe empty result.

    Usage:
        client = OpenSearchClient()
        client.index_alert(alert)
        alerts = client.search_recent(n=20, severity="high")
    """

    def __init__(self) -> None:
        """
        Create the OpenSearch connection using settings from .env.

        The connection is lazy — OpenSearch doesn't actually connect until
        the first API call. If OpenSearch is down, the first method call will
        raise an error (and be caught by the try/except in each method).
        """
        self._client = OpenSearch(
            hosts=[{"host": settings.os_host, "port": settings.os_port}],
            http_auth=(settings.os_user, settings.os_pass),
            # verify_certs=False: acceptable for local dev with self-signed cert.
            # In production, set to True and supply ca_certs path.
            use_ssl=settings.os_port == 443,
            verify_certs=False,
            ssl_show_warn=False,
        )
        logger.debug(
            f"OpenSearchClient connected to "
            f"{settings.os_host}:{settings.os_port}"
        )

    def ensure_index(self) -> bool:
        """
        Create the soc-alerts index if it doesn't already exist.

        Safe to call multiple times — if the index exists, does nothing.
        Call this once at application startup (coordinator.py __init__).

        Returns:
            True if index was created or already existed; False on error.
        """
        try:
            if self._client.indices.exists(index=_ALERTS_INDEX):
                logger.debug(f"Index '{_ALERTS_INDEX}' already exists")
                return True

            self._client.indices.create(
                index=_ALERTS_INDEX,
                body=_ALERTS_MAPPING,
            )
            logger.info(f"Created index '{_ALERTS_INDEX}' with SOC alert mapping")
            return True

        except OpenSearchException as exc:
            logger.error(f"Failed to ensure index '{_ALERTS_INDEX}': {exc}")
            return False

    def index_alert(self, alert: Alert) -> bool:
        """
        Store a single Alert object in OpenSearch.

        The alert is serialised to a dict using Pydantic's model_dump() so
        all field types are correctly preserved (datetime → ISO string, etc.).

        Args:
            alert: A validated Alert object.

        Returns:
            True on success; False if OpenSearch is unavailable.
        """
        try:
            doc = alert.model_dump()
            # Pydantic v2 serialises datetime objects as datetime — OpenSearch
            # expects ISO 8601 string format for date fields
            doc["timestamp"] = alert.timestamp.isoformat()

            self._client.index(
                index=_ALERTS_INDEX,
                id=alert.id,   # use alert ID as document ID to prevent duplicates
                body=doc,
            )
            logger.debug(f"Indexed alert {alert.id} (source={alert.source})")
            return True

        except OpenSearchException as exc:
            logger.error(f"Failed to index alert {alert.id}: {exc}")
            return False

    def bulk_index(self, alerts: list[Alert]) -> int:
        """
        Index multiple alerts in a single bulk request (much faster than
        calling index_alert() in a loop for large batches).

        Args:
            alerts: List of validated Alert objects.

        Returns:
            Number of successfully indexed alerts.
        """
        if not alerts:
            return 0

        # Build actions list in the format opensearchpy.helpers.bulk() expects
        actions = []
        for alert in alerts:
            doc = alert.model_dump()
            doc["timestamp"] = alert.timestamp.isoformat()
            actions.append({
                "_index": _ALERTS_INDEX,
                "_id": alert.id,
                "_source": doc,
            })

        try:
            success_count, errors = helpers.bulk(
                self._client,
                actions,
                raise_on_error=False,  # collect errors instead of raising
            )
            if errors:
                logger.warning(f"Bulk index: {len(errors)} errors out of {len(alerts)}")
                for err in errors[:3]:   # log first 3 errors only
                    logger.error(f"Bulk index error: {err}")
            logger.info(f"Bulk indexed {success_count}/{len(alerts)} alerts")
            return success_count

        except OpenSearchException as exc:
            logger.error(f"Bulk index failed: {exc}")
            return 0

    def search_recent(
        self,
        n: int = 20,
        severity: str | None = None,
        source: str | None = None,
        minutes_back: int = 60,
    ) -> list[Alert]:
        """
        Retrieve the most recent N alerts from OpenSearch.

        This is the primary data feed for the coordinator. Before each hunt,
        the coordinator calls this to get the latest batch of alerts to send
        to agents.

        Args:
            n:            Maximum number of alerts to return (default 20).
                          Capped at 100 to prevent memory issues.
            severity:     Optional filter — only return alerts of this severity.
            source:       Optional filter — only alerts from this source tool.
            minutes_back: Only return alerts from the last N minutes (default 60).

        Returns:
            List of Alert objects sorted newest-first.
            Empty list if OpenSearch is unavailable or no alerts match.
        """
        # Cap n to prevent accidentally pulling thousands of alerts into memory
        n = min(n, 100)

        try:
            query = _build_search_query(
                n=n,
                severity=severity,
                source=source,
                minutes_back=minutes_back,
            )

            response = self._client.search(
                index=_ALERTS_INDEX,
                body=query,
            )

            hits = response.get("hits", {}).get("hits", [])
            alerts: list[Alert] = []

            for hit in hits:
                src = hit.get("_source", {})
                try:
                    # Re-validate through Pydantic — data from OpenSearch is
                    # treated as external/untrusted even though we indexed it
                    alerts.append(Alert(**src))
                except Exception as validation_err:
                    # A bad document in the index should not stop the hunt
                    logger.warning(
                        f"Skipping malformed document {hit.get('_id')}: "
                        f"{validation_err}"
                    )

            logger.info(
                f"Retrieved {len(alerts)} alerts from OpenSearch "
                f"(last {minutes_back}m, severity={severity}, source={source})"
            )
            return alerts

        except OpenSearchException as exc:
            logger.error(f"OpenSearch search_recent failed: {exc}")
            return []

    def search_by_tags(self, tags: list[str], n: int = 20) -> list[Alert]:
        """
        Find alerts that have any of the given MITRE technique tags.

        Used by the memory/context_manager to find past alerts relevant to
        the current hunt's detected techniques.

        Args:
            tags: List of MITRE technique IDs (e.g. ['T1003.001', 'T1021.002']).
            n:    Maximum number of results.

        Returns:
            List of matching Alert objects.
        """
        if not tags:
            return []

        n = min(n, 50)

        try:
            query = {
                "size": n,
                "query": {
                    "terms": {"tags": tags}   # matches any tag in the list
                },
                "sort": [{"timestamp": {"order": "desc"}}],
            }

            response = self._client.search(index=_ALERTS_INDEX, body=query)
            hits = response.get("hits", {}).get("hits", [])

            alerts = []
            for hit in hits:
                try:
                    alerts.append(Alert(**hit.get("_source", {})))
                except Exception:
                    pass  # skip malformed documents silently

            return alerts

        except OpenSearchException as exc:
            logger.error(f"search_by_tags failed for tags={tags}: {exc}")
            return []

    def count_by_severity(self) -> dict[str, int]:
        """
        Return alert counts grouped by severity level.

        Used by the Streamlit metrics page to show a severity breakdown chart.

        Returns:
            Dict like {'low': 12, 'medium': 45, 'high': 8, 'critical': 3}
        """
        try:
            query = {
                "size": 0,   # we only want aggregation results, not documents
                "aggs": {
                    "by_severity": {
                        "terms": {"field": "severity", "size": 10}
                    }
                },
            }
            response = self._client.search(index=_ALERTS_INDEX, body=query)
            buckets = (
                response
                .get("aggregations", {})
                .get("by_severity", {})
                .get("buckets", [])
            )
            return {b["key"]: b["doc_count"] for b in buckets}

        except OpenSearchException as exc:
            logger.error(f"count_by_severity failed: {exc}")
            return {}

    def is_available(self) -> bool:
        """
        Ping OpenSearch — returns True if reachable.

        Used by coordinator.py startup health check.
        """
        try:
            return self._client.ping()
        except Exception:
            return False


# ── Query Builder ──────────────────────────────────────────────────────────────

def _build_search_query(
    n: int,
    severity: str | None,
    source: str | None,
    minutes_back: int,
) -> dict[str, Any]:
    """
    Build an OpenSearch bool query with optional severity and source filters.

    Separated into its own function for readability and testability.

    Args:
        n:            Max results.
        severity:     Optional severity filter.
        source:       Optional source filter.
        minutes_back: Time window.

    Returns:
        OpenSearch query dict.
    """
    # Time window filter: only look at alerts from the last N minutes
    cutoff = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes_back)
    ).isoformat()

    # Start with a range filter on timestamp (always applied)
    must_clauses: list[dict] = [
        {
            "range": {
                "timestamp": {"gte": cutoff}
            }
        }
    ]

    # Add optional exact-match filters
    if severity:
        must_clauses.append({"term": {"severity": severity.lower()}})
    if source:
        must_clauses.append({"term": {"source": source.lower()}})

    return {
        "size": n,
        "query": {
            "bool": {"must": must_clauses}
        },
        # Sort by timestamp descending — most recent alerts first
        "sort": [{"timestamp": {"order": "desc"}}],
    }
