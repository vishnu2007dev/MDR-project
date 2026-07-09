# sruthi and vishnu
import json
from typing import Iterator
import redis
from loguru import logger
from shared.config import settings
class RedisClient:
    _AGENT_STATE_TTL_SECONDS = 600
    def __init__(self) -> None:
        try:
            self._pool = redis.ConnectionPool.from_url(
                settings.redis_url,
            )
            self._client = redis.Redis(connection_pool=self._pool)
            self._client.ping()
            logger.info(f"RedisClient connected — url={settings.redis_url}")
        except redis.ConnectionError as exc:
            logger.error(
                f"Cannot connect to Valkey at {settings.redis_url}: {exc}. "
                "Is Valkey running? Try: docker-compose up -d valkey"
            )
            raise
    def set_agent_state(self, agent: str, state: dict) -> None:
        try:
            key = f"soc:agent:{agent}:state"
            self._client.setex(
                key,
                json.dumps(state),
            )
            logger.debug(f"Agent state set — agent={agent} state={state}")
        except Exception as exc:
            logger.warning(f"Failed to set agent state for {agent}: {exc}")
    def get_agent_state(self, agent: str) -> dict:
        try:
            key = f"soc:agent:{agent}:state"
            raw = self._client.get(key)
            if raw is None:
                return {"status": "unknown"}
            return json.loads(raw)
        except Exception as exc:
            logger.warning(f"Failed to get agent state for {agent}: {exc}")
            return {"status": "unknown"}
    def publish(self, channel: str, message: dict) -> None:
        try:
            payload = json.dumps(message, default=str)
            subscriber_count = self._client.publish(channel, payload)
            logger.debug(
                f"Published to channel '{channel}' — "
                f"{subscriber_count} subscriber(s) received it"
            )
        except Exception as exc:
            logger.error(f"Failed to publish to channel '{channel}': {exc}")
            raise
    def subscribe(self, channel: str) -> Iterator[dict]:
        try:
            pubsub = self._client.pubsub()
            pubsub.subscribe(channel)
            logger.info(f"Subscribed to channel '{channel}'")
            for raw_message in pubsub.listen():
                if raw_message["type"] != "message":
                    continue
                try:
                    yield json.loads(raw_message["data"])
                except json.JSONDecodeError as exc:
                    logger.warning(
                        f"Received non-JSON message on channel '{channel}': {exc}"
                    )
                    continue
        except Exception as exc:
            logger.error(f"Subscription to '{channel}' failed: {exc}")
            raise
