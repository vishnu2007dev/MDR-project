# sruthi and vishnu
import os
from dataclasses import dataclass, field
from pathlib import Path
from dotenv import load_dotenv
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_PROJECT_ROOT / ".env", override=False)
def _require(key: str) -> str:
    value = os.getenv(key)
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{key}' is not set. "
            f"Check your .env file at {_PROJECT_ROOT / '.env'}"
        )
    return value
def _optional(key: str, default: str = "") -> str:
    return os.getenv(key, default)
@dataclass(frozen=True)
class Settings:
    wazuh_url: str          = field(default_factory=lambda: _optional("WAZUH_URL", "https://localhost:55000"))
    wazuh_user: str         = field(default_factory=lambda: _optional("WAZUH_USER", "admin"))
    wazuh_pass: str         = field(default_factory=lambda: _optional("WAZUH_PASS", ""))
    wazuh_verify_ssl_raw: str = field(default_factory=lambda: _optional("WAZUH_VERIFY_SSL", "false"))
    os_host: str            = field(default_factory=lambda: _optional("OS_HOST", "localhost"))
    os_port: int            = field(default_factory=lambda: int(_optional("OS_PORT", "9200")))
    os_user: str            = field(default_factory=lambda: _optional("OS_USER", "admin"))
    os_pass: str            = field(default_factory=lambda: _optional("OS_PASS", "admin"))
    ollama_url: str         = field(default_factory=lambda: _optional("OLLAMA_URL", "http://localhost:11434"))
    ollama_model: str       = field(default_factory=lambda: _optional("OLLAMA_MODEL", "mistral:22b"))
    ollama_fallback: str    = field(default_factory=lambda: _optional("OLLAMA_FALLBACK_MODEL", "mistral"))
    misp_url: str           = field(default_factory=lambda: _optional("MISP_URL", "http://localhost:8080"))
    misp_key: str           = field(default_factory=lambda: _optional("MISP_KEY", ""))
    opencti_url: str        = field(default_factory=lambda: _optional("OPENCTI_URL", "http://localhost:8081"))
    opencti_token: str      = field(default_factory=lambda: _optional("OPENCTI_TOKEN", ""))
    redis_url: str          = field(default_factory=lambda: _optional("REDIS_URL", "redis://localhost:6379"))
    db_url: str             = field(default_factory=lambda: _optional("DB_URL", "sqlite:///soc_hunts.db"))
    thehive_url: str        = field(default_factory=lambda: _optional("THEHIVE_URL", "http://localhost:9000"))
    thehive_key: str        = field(default_factory=lambda: _optional("THEHIVE_API_KEY", ""))
    cortex_url: str         = field(default_factory=lambda: _optional("CORTEX_URL", "http://localhost:9001"))
    cortex_key: str         = field(default_factory=lambda: _optional("CORTEX_API_KEY", ""))
    vector_backend: str     = field(default_factory=lambda: _optional("VECTOR_STORE_BACKEND", "faiss"))
    vector_path: str        = field(default_factory=lambda: _optional("VECTOR_STORE_PATH", "./data/vector_store"))
    atomic_path: str        = field(default_factory=lambda: _optional("ATOMIC_RED_TEAM_PATH", "/opt/atomic-red-team"))
    identity_log_path: str  = field(default_factory=lambda: _optional("IDENTITY_LOG_PATH", "./data/identity_logs.json"))
    @property
    def wazuh_verify_ssl(self) -> bool:
        return self.wazuh_verify_ssl_raw.lower() == "true"
settings = Settings()
