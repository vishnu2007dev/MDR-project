"""Quick SOC stack health check — run before a test hunt."""
from __future__ import annotations

import socket
import sys
from pathlib import Path

import requests
import urllib3

urllib3.disable_warnings()

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from collection.endpoint.wazuh_agent import WazuhAgent
from intel.misp_client import misp_client
from intel.opencti_client import opencti_client
from llm.llm_client import llm_client
from soar.cortex_client import cortex_client
from soar.iris_client import IrisClient


def _port_open(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False


def main() -> int:
    print("=== SOC STACK HEALTH ===\n")
    issues: list[str] = []

    # Ollama
    try:
        tags = requests.get("http://localhost:11434/api/tags", timeout=5).json()
        models = [m["name"] for m in tags.get("models", [])]
        print(f"Ollama API:        OK")
        print(f"  Models:          {', '.join(models) or 'none'}")
        if "phi3:latest" in models:
            print("phi3:latest:       INSTALLED")
        else:
            print("phi3:latest:       MISSING")
            issues.append("phi3:latest not installed — run: ollama pull phi3:latest")
        if llm_client.is_available():
            print(f"LLM client:        OK ({llm_client._primary_model})")
        else:
            print("LLM client:        DOWN")
            issues.append("LLM client cannot reach Ollama")
    except Exception as exc:
        print(f"Ollama API:        DOWN — {exc}")
        issues.append("Ollama not running — start Ollama app or ollama serve")

    print()

    iris = IrisClient()
    if iris.is_available():
        print(f"DFIR-IRIS:         OK ({iris.ui_url})")
    else:
        print("DFIR-IRIS:         DOWN")
        issues.append("IRIS unreachable — check docker in infra/iris/iris-web")

    for name, client in [
        ("MISP", misp_client),
        ("OpenCTI", opencti_client),
        ("Cortex", cortex_client),
    ]:
        ok = client.is_available()
        print(f"{name + ':':18}{'OK' if ok else 'DOWN'}")
        if not ok:
            issues.append(f"{name} unreachable")

    wazuh = WazuhAgent()
    w_ok = wazuh.is_available()
    print(f"{'Wazuh:':18}{'OK' if w_ok else 'DOWN — synthetic fallback only'}")

    print(f"{'Redis/Valkey:':18}{'OK' if _port_open('localhost', 6379) else 'DOWN'}")
    if not _port_open("localhost", 6379):
        issues.append("Redis port 6379 not open")

    try:
        r = requests.get("http://localhost:8502/_stcore/health", timeout=3)
        print(f"{'Streamlit UI:':18}{'OK' if r.status_code == 200 else 'HTTP ' + str(r.status_code)}")
    except Exception:
        print(f"{'Streamlit UI:':18}NOT RUNNING")
        issues.append("Dashboard not running — streamlit run ui/dashboard.py --server.port 8502")

    print()
    if issues:
        print("ISSUES:")
        for i, item in enumerate(issues, 1):
            print(f"  {i}. {item}")
        print("\nStatus: NOT READY for full test run")
        return 1

    print("Status: READY for test run")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
