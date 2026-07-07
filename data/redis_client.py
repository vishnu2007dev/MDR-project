"""
data/redis_client.py — Valkey/Redis pub/sub and shared agent state.

Two jobs in this system:

    1. Pub/Sub (publish/subscribe):
       The HuntCoordinator publishes a HuntResult the moment a hunt completes.
       The Streamlit dashboard subscribes to the same channel and updates its
       display instantly — no page refresh or polling loop needed.

       Publisher: coordinator.py → redis.publish('hunt.results', result)
       Subscriber: ui/pages/hunt.py → for msg in redis.subscribe('hunt.results')

    2. Shared agent state:
       Each agent writes its current status ('idle', 'running', 'done') to a
       Redis key. The dashboard reads these keys to show which agents are
       currently active during a hunt.

Why Valkey instead of Redis?
    Valkey is a community fork of Redis 7.2 maintained under the BSD license —
    fully open source with no commercial restrictions. It uses the exact same
    protocol and Python client library, so our code works unchanged.

Security note:
    All data stored in Valkey is considered transient state — hunt results are
    the authoritative copy in the SQLite/PostgreSQL database. If Valkey
    restarts and loses its data, no hunt results are lost.
"""

import json
from typing import Iterator

# redis-py: the standard Python client for Redis and Valkey.
# Works with Valkey because Valkey implements the exact same protocol.
import redis
from loguru import logger

from shared.config import settings


class RedisClient:
    """
    Interface for all Valkey/Redis operations in the SOC system.

    Wraps the redis-py library with:
        - Automatic JSON serialisation (all values stored as JSON strings)
        - Error logging on every operation
        - Type-safe return values

    Usage:
        r = RedisClient()
        r.set_agent_state("endpoint", {"status": "running"})
        r.publish("hunt.results", result.model_dump())

        for message in r.subscribe("hunt.results"):
            update_dashboard(message)
    """

    # TTL (time to live) for agent state keys — automatically expires after
    # 10 minutes so stale "running" states don't persist if an agent crashes
    _AGENT_STATE_TTL_SECONDS = 600

    def __init__(self) -> None:
        """
        Create a connection pool to the Valkey server.

        Why a connection pool?
            Opening a new TCP connection for every operation is slow.
            A pool maintains a set of reusable connections and hands one
            out for each operation, returning it to the pool when done.

        decode_responses=True means all values come back as Python strings
        rather than raw bytes — no need to call .decode('utf-8') everywhere.
        """
        try:
            # from_url parses redis://localhost:6379 into host, port, db, etc.
            self._pool = redis.ConnectionPool.from_url(
                settings.redis_url,
                decode_responses=True,  # return str not bytes
                max_connections=20,     # enough for 4 parallel agents + dashboard
            )
            # Create the client that uses the pool
            self._client = redis.Redis(connection_pool=self._pool)

            # Verify the connection is actually working at startup
            # rather than discovering it's broken mid-hunt
            self._client.ping()
            logger.info(f"RedisClient connected — url={settings.redis_url}")

        except redis.ConnectionError as exc:
            logger.error(
                f"Cannot connect to Valkey at {settings.redis_url}: {exc}. "
                "Is Valkey running? Try: docker-compose up -d valkey"
            )
            raise

    # ── Agent state ───────────────────────────────────────────────────────────

    def set_agent_state(self, agent: str, state: dict) -> None:
        """
        Write the current state of an agent to Valkey.

        The dashboard reads these keys to show live agent status spinners.

        Args:
            agent: Agent name ('endpoint', 'network', 'identity', 'intel').
            state: Dict describing current state, e.g. {"status": "running",
                   "alerts_processed": 10}.
        """
        try:
            key = f"soc:agent:{agent}:state"
            # json.dumps converts the dict to a string for storage
            self._client.setex(
                key,
                self._AGENT_STATE_TTL_SECONDS,  # auto-expire so stale states vanish
                json.dumps(state),
            )
            logger.debug(f"Agent state set — agent={agent} state={state}")

        except Exception as exc:
            # Don't crash the hunt if state update fails — it's non-critical
            logger.warning(f"Failed to set agent state for {agent}: {exc}")

    def get_agent_state(self, agent: str) -> dict:
        """
        Read the current state of an agent.

        Returns:
            State dict, or {"status": "unknown"} if the key has expired
            or the agent has never written its state.
        """
        try:
            key = f"soc:agent:{agent}:state"
            raw = self._client.get(key)
            if raw is None:
                return {"status": "unknown"}
            return json.loads(raw)

        except Exception as exc:
            logger.warning(f"Failed to get agent state for {agent}: {exc}")
            return {"status": "unknown"}

    # ── Pub/Sub ───────────────────────────────────────────────────────────────

    def publish(self, channel: str, message: dict) -> None:
        """
        Publish a message to a Valkey pub/sub channel.

        Used by the coordinator to broadcast a completed HuntResult to all
        dashboard subscribers the moment a hunt finishes.

        Args:
            channel: Channel name (e.g. 'hunt.results').
            message: Dict to broadcast. Will be JSON-serialised.
        """
        try:
            # json.dumps with default=str handles datetime objects and
            # any other non-JSON-serialisable types by converting to string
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
        """
        Subscribe to a Valkey pub/sub channel and yield messages as they arrive.

        This is a blocking generator — it yields one dict per message received.
        Use in a loop in the dashboard:

            for result_dict in redis.subscribe("hunt.results"):
                display_result(result_dict)

        Args:
            channel: Channel name to subscribe to.

        Yields:
            Decoded dict from each published message.

        Raises:
            Exception: If the subscription cannot be established.
        """
        try:
            # pubsub() creates a new subscription object.
            # A separate object is needed because subscribe() changes the
            # connection into a dedicated listen mode — it can no longer
            # be used for regular commands like get() or set().
            pubsub = self._client.pubsub()
            pubsub.subscribe(channel)
            logger.info(f"Subscribed to channel '{channel}'")

            for raw_message in pubsub.listen():
                # pubsub.listen() yields two types of messages:
                #   'subscribe' — confirmation message when subscription starts
                #   'message'   — actual data published by a publisher
                # We only want the actual data messages.
                if raw_message["type"] != "message":
                    continue

                try:
                    # Deserialise the JSON string back to a dict
                    yield json.loads(raw_message["data"])
                except json.JSONDecodeError as exc:
                    # Log and skip malformed messages rather than crashing
                    logger.warning(
                        f"Received non-JSON message on channel '{channel}': {exc}"
                    )
                    continue

        except Exception as exc:
            logger.error(f"Subscription to '{channel}' failed: {exc}")
            raise
