"""
shared/config.py — Centralised configuration loader.

All environment variables are loaded here once from the .env file.
Every other module imports the `settings` singleton from this file.

Why centralise config?
    If WAZUH_URL changes, you update .env — not 10 different files.
    If a required variable is missing, the error surfaces immediately at
    startup (when this module is first imported), not mid-hunt when a
    component tries to use the value.

Why python-dotenv?
    It reads a .env file and injects its key=value pairs into os.environ
    automatically. Without it, you'd have to manually export every variable
    in your shell before running the app. It also keeps secrets out of the
    shell history and out of source control.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

# python-dotenv: reads .env file from the project root and loads all
# KEY=VALUE pairs into os.environ so os.getenv() can find them
from dotenv import load_dotenv

# Resolve the project root (two levels up from this file: shared/ → soc-project/)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Load .env — override=False means existing shell env vars take priority,
# which is correct behaviour for CI/CD environments
load_dotenv(_PROJECT_ROOT / ".env", override=False)


def _require(key: str) -> str:
    """
    Read a required environment variable and raise a clear error if missing.

    Why: os.getenv() returns None silently when a variable is missing.
    That None then causes a confusing AttributeError or ConnectionError
    somewhere deep in the code. This function makes the root cause obvious.
    """
    value = os.getenv(key)
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{key}' is not set. "
            f"Check your .env file at {_PROJECT_ROOT / '.env'}"
        )
    return value


def _optional(key: str, default: str = "") -> str:
    """Read an optional environment variable, returning default if absent."""
    return os.getenv(key, default)


def iris_url() -> str:
    """IRIS base URL — reads env directly so stale Settings caches still work."""
    return getattr(settings, "iris_url", None) or _optional("IRIS_URL", "https://localhost:8444")


def iris_api_key() -> str:
    return getattr(settings, "iris_api_key", None) or _optional("IRIS_API_KEY", "")


def iris_customer_id() -> int:
    raw = getattr(settings, "iris_customer_id", None)
    if raw is not None:
        return int(raw)
    return int(_optional("IRIS_CUSTOMER_ID", "1"))


def iris_verify_ssl() -> bool:
    raw = getattr(settings, "iris_verify_ssl", None)
    if raw is not None:
        return bool(raw)
    return _optional("IRIS_VERIFY_SSL", "false").lower() == "true"


@dataclass(frozen=True)
class Settings:
    """
    All configuration for the SOC system in one place.

    frozen=True means this object cannot be modified after creation —
    configuration should not change at runtime. Any attempt to do so
    raises a FrozenInstanceError immediately, preventing accidental mutation.

    Sections:
        Wazuh       — endpoint data collection
        OpenSearch  — SIEM storage
        Ollama      — local LLM server
        MISP        — threat intelligence feeds
        OpenCTI     — threat intelligence graph
        Redis       — pub/sub and shared agent state
        Database    — structured hunt storage
        IRIS        — case management (DFIR-IRIS)
        TheHive     — legacy case management (optional)
        Cortex      — automated IOC enrichment
        Vector Store — agent memory (FAISS/ChromaDB)
        Attack Sim  — Atomic Red Team path
        Identity    — EntraGoat/Azure log path
    """

    # ── Wazuh ────────────────────────────────────────────────────────────────
    wazuh_url: str          = field(default_factory=lambda: _optional("WAZUH_URL", "https://localhost:55000"))
    wazuh_user: str         = field(default_factory=lambda: _optional("WAZUH_USER", "admin"))
    wazuh_pass: str         = field(default_factory=lambda: _optional("WAZUH_PASS", ""))
    # verify_ssl as string because env vars are always strings;
    # convert to bool with the property below
    wazuh_verify_ssl_raw: str = field(default_factory=lambda: _optional("WAZUH_VERIFY_SSL", "false"))

    # ── OpenSearch ───────────────────────────────────────────────────────────
    os_host: str            = field(default_factory=lambda: _optional("OS_HOST", "localhost"))
    os_port: int            = field(default_factory=lambda: int(_optional("OS_PORT", "9200")))
    os_user: str            = field(default_factory=lambda: _optional("OS_USER", "admin"))
    os_pass: str            = field(default_factory=lambda: _optional("OS_PASS", "admin"))
    os_use_ssl_raw: str     = field(default_factory=lambda: _optional("OS_USE_SSL", "true"))
    os_verify_ssl_raw: str  = field(default_factory=lambda: _optional("OS_VERIFY_SSL", "false"))

    # ── Ollama / LLM ─────────────────────────────────────────────────────────
    ollama_url: str         = field(default_factory=lambda: _optional("OLLAMA_URL", "http://localhost:11434"))
    ollama_model: str       = field(default_factory=lambda: _optional("OLLAMA_MODEL", "mistral:22b"))
    ollama_fallback: str    = field(default_factory=lambda: _optional("OLLAMA_FALLBACK_MODEL", "mistral"))

    # ── MISP ─────────────────────────────────────────────────────────────────
    misp_url: str           = field(default_factory=lambda: _optional("MISP_URL", "http://localhost:8080"))
    misp_key: str           = field(default_factory=lambda: _optional("MISP_KEY", ""))

    # ── OpenCTI ──────────────────────────────────────────────────────────────
    opencti_url: str        = field(default_factory=lambda: _optional("OPENCTI_URL", "http://localhost:8081"))
    opencti_token: str      = field(default_factory=lambda: _optional("OPENCTI_TOKEN", ""))

    # ── Valkey / Redis ────────────────────────────────────────────────────────
    redis_url: str          = field(default_factory=lambda: _optional("REDIS_URL", "redis://localhost:6379"))

    # ── Database ─────────────────────────────────────────────────────────────
    db_url: str             = field(default_factory=lambda: _optional("DB_URL", "sqlite:///soc_hunts.db"))

    # ── DFIR-IRIS (Case Management) ───────────────────────────────────────────
    iris_url: str           = field(default_factory=lambda: _optional("IRIS_URL", "https://localhost:8444"))
    iris_api_key: str       = field(default_factory=lambda: _optional("IRIS_API_KEY", ""))
    iris_customer_id: int = field(
        default_factory=lambda: int(_optional("IRIS_CUSTOMER_ID", "1"))
    )
    iris_verify_ssl: bool   = field(
        default_factory=lambda: _optional("IRIS_VERIFY_SSL", "false").lower() == "true"
    )

    # ── TheHive (legacy — optional) ───────────────────────────────────────────
    thehive_url: str        = field(default_factory=lambda: _optional("THEHIVE_URL", "http://localhost:9000"))
    thehive_key: str        = field(default_factory=lambda: _optional("THEHIVE_API_KEY", ""))

    # ── Cortex ────────────────────────────────────────────────────────────────
    cortex_url: str         = field(default_factory=lambda: _optional("CORTEX_URL", "http://localhost:9001"))
    cortex_key: str         = field(default_factory=lambda: _optional("CORTEX_API_KEY", ""))

    # ── Vector Store ──────────────────────────────────────────────────────────
    vector_backend: str     = field(default_factory=lambda: _optional("VECTOR_STORE_BACKEND", "faiss"))
    vector_path: str        = field(default_factory=lambda: _optional("VECTOR_STORE_PATH", "./data/vector_store"))

    # ── Attack Simulation ─────────────────────────────────────────────────────
    atomic_path: str        = field(default_factory=lambda: _optional("ATOMIC_RED_TEAM_PATH", "/opt/atomic-red-team"))

    # ── Identity Logs ─────────────────────────────────────────────────────────
    identity_log_path: str  = field(default_factory=lambda: _optional("IDENTITY_LOG_PATH", "./data/identity_logs.json"))

    @property
    def wazuh_verify_ssl(self) -> bool:
        """
        Convert the string env var to a proper Python bool.

        Environment variables are always strings. "false" != False in Python,
        so we normalise here. Any value other than "true" (case-insensitive)
        is treated as False — safe default for dev environments.
        """
        return self.wazuh_verify_ssl_raw.lower() == "true"

    @property
    def os_use_ssl(self) -> bool:
        """Whether OpenSearch/Wazuh Indexer expects HTTPS (true for Wazuh 4.x)."""
        return self.os_use_ssl_raw.lower() == "true"

    @property
    def os_verify_ssl(self) -> bool:
        return self.os_verify_ssl_raw.lower() == "true"


# Module-level singleton — imported by all other modules as:
#   from shared.config import settings
#
# Created once when this module is first imported. frozen=True ensures
# no module can accidentally mutate it.
settings = Settings()
