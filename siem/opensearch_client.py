# sruthi and vishnu
from __future__ import annotations
from datetime import datetime, timezone, timedelta
from typing import Any
from loguru import logger
from opensearchpy import OpenSearch, OpenSearchException, helpers
from shared.config import settings
from shared.schemas import Alert
_ALERTS_INDEX = "soc-alerts"
_ALERTS_MAPPING = {
    "mappings": {
        "properties": {
            "source":    {"type": "keyword"},
            "severity":  {"type": "keyword"},
        }
    },
    "settings": {
    },
}
class OpenSearchClient:
    def __init__(self) -> None:
        self._client = OpenSearch(
            hosts=[{"host": settings.os_host, "port": settings.os_port}],
            http_auth=(settings.os_user, settings.os_pass),
            use_ssl=settings.os_port == 443,
            verify_certs=False,
            ssl_show_warn=False,
        )
        logger.debug(
            f"OpenSearchClient connected to "
            f"{settings.os_host}:{settings.os_port}"
        )
    def ensure_index(self) -> bool:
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
        try:
            doc = alert.model_dump()
            doc["timestamp"] = alert.timestamp.isoformat()
            self._client.index(
                index=_ALERTS_INDEX,
                body=doc,
            )
            logger.debug(f"Indexed alert {alert.id} (source={alert.source})")
            return True
        except OpenSearchException as exc:
            logger.error(f"Failed to index alert {alert.id}: {exc}")
            return False
    def bulk_index(self, alerts: list[Alert]) -> int:
        if not alerts:
            return 0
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
            )
            if errors:
                logger.warning(f"Bulk index: {len(errors)} errors out of {len(alerts)}")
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
                    alerts.append(Alert(**src))
                except Exception as validation_err:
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
        if not tags:
            return []
        n = min(n, 50)
        try:
            query = {
                "size": n,
                "query": {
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
            return alerts
        except OpenSearchException as exc:
            logger.error(f"search_by_tags failed for tags={tags}: {exc}")
            return []
    def count_by_severity(self) -> dict[str, int]:
        try:
            query = {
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
        try:
            return self._client.ping()
        except Exception:
            return False
def _build_search_query(
    n: int,
    severity: str | None,
    source: str | None,
    minutes_back: int,
) -> dict[str, Any]:
    cutoff = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes_back)
    ).isoformat()
    must_clauses: list[dict] = [
        {
            "range": {
                "timestamp": {"gte": cutoff}
            }
        }
    ]
    if severity:
        must_clauses.append({"term": {"severity": severity.lower()}})
    if source:
        must_clauses.append({"term": {"source": source.lower()}})
    return {
        "size": n,
        "query": {
            "bool": {"must": must_clauses}
        },
        "sort": [{"timestamp": {"order": "desc"}}],
    }
