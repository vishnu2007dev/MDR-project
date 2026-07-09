# sruthi and vishnu
from __future__ import annotations
import json
import os
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from loguru import logger
from shared.config import settings
from attack_sim.scenarios import SCENARIOS
_RESULTS_DIR = Path(__file__).parent / "results"
class AtomicRunner:
    def __init__(self) -> None:
        self._art_path = settings.atomic_path
        self._available = False
        _RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        if not self._art_path:
            logger.warning("AtomicRunner: ATOMIC_RED_TEAM_PATH not set in .env")
            return
        if not Path(self._art_path).exists():
            logger.warning(f"AtomicRunner: path not found: {self._art_path}")
            return
        self._available = True
        logger.info(f"AtomicRunner ready — ART path: {self._art_path}")
    def run(self, technique_id: str, test_number: int = 1) -> dict:
        start_time = datetime.now(timezone.utc)
        if not self._available:
            logger.warning(f"AtomicRunner: not available — skipping {technique_id}")
            return _make_result(technique_id, test_number, False, "", "ART not configured", start_time)
        import re
        if not re.match(r'^T\d{4}(\.\d{3})?$', technique_id):
            logger.error(f"AtomicRunner: invalid technique_id format: {technique_id}")
            return _make_result(technique_id, test_number, False, "", "Invalid technique ID", start_time)
        cmd = [
            "pwsh",
            "-Command",
            (
                f"Import-Module '{self._art_path}/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1' -Force; "
                f"Invoke-AtomicTest {technique_id} -TestNumbers {test_number} "
                f"-AtomicTechniquesPath '{self._art_path}/atomics'"
            ),
        ]
        logger.info(f"AtomicRunner: executing {technique_id} test #{test_number}")
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
            )
            success = proc.returncode == 0
            stdout = proc.stdout[:2000]
            stderr = proc.stderr[:500]
            if success:
                logger.info(f"AtomicRunner: {technique_id} test #{test_number} SUCCESS")
            else:
                logger.warning(
                    f"AtomicRunner: {technique_id} test #{test_number} "
                    f"exit_code={proc.returncode}"
                )
            result = _make_result(technique_id, test_number, success, stdout, stderr, start_time)
            self._save_result(result)
            return result
        except subprocess.TimeoutExpired:
            logger.error(f"AtomicRunner: {technique_id} timed out after 120s")
            return _make_result(technique_id, test_number, False, "", "Timeout after 120s", start_time)
        except FileNotFoundError:
            logger.error("AtomicRunner: 'pwsh' not found — install PowerShell Core")
            return _make_result(technique_id, test_number, False, "", "pwsh not found", start_time)
        except Exception as exc:
            logger.error(f"AtomicRunner.run failed: {exc}")
            return _make_result(technique_id, test_number, False, "", str(exc), start_time)
    def run_scenario(self, name: str) -> list[dict]:
        import time
        techniques = SCENARIOS.get(name)
        if not techniques:
            logger.error(f"AtomicRunner: unknown scenario '{name}'")
            return []
        logger.info(f"AtomicRunner: running scenario '{name}' ({len(techniques)} techniques)")
        results: list[dict] = []
        for i, technique_id in enumerate(techniques):
            result = self.run(technique_id)
            results.append(result)
            if i < len(techniques) - 1:
                time.sleep(5)
        return results
    def list_available(self) -> list[str]:
        return list(SCENARIOS.keys())
    def is_available(self) -> bool:
        return self._available
    def _save_result(self, result: dict) -> None:
        try:
            ts = result["timestamp"].replace(":", "-").replace("+", "")[:19]
            technique = result["technique_id"].replace(".", "_")
            filename = _RESULTS_DIR / f"{technique}_{ts}.json"
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, default=str)
        except Exception as exc:
            logger.debug(f"AtomicRunner: could not save result: {exc}")
def _make_result(
    technique_id: str,
    test_number: int,
    success: bool,
    stdout: str,
    stderr: str,
    start_time: datetime,
) -> dict:
    end_time = datetime.now(timezone.utc)
    duration = (end_time - start_time).total_seconds()
    return {
        "technique_id": technique_id,
        "test_number":  test_number,
        "success":      success,
        "stdout":       stdout,
        "stderr":       stderr,
        "timestamp":    end_time.isoformat(),
        "duration_s":   round(duration, 1),
    }
