# sruthi and vishnu
from __future__ import annotations
import time
from typing import TYPE_CHECKING
from loguru import logger
if TYPE_CHECKING:
    from siem.opensearch_client import OpenSearchClient
SCENARIOS: dict[str, list[str]] = {
    "credential_abuse": [
    ],
    "lateral_movement": [
    ],
    "c2_beaconing": [
    ],
}
_DETECTION_WAIT_S = 90
def run_and_validate(
    scenario_name: str,
    siem: "OpenSearchClient",
    runner=None,
) -> dict:
    if scenario_name not in SCENARIOS:
        logger.error(f"Unknown scenario '{scenario_name}'. Available: {list(SCENARIOS.keys())}")
        return {"error": f"Unknown scenario: {scenario_name}"}
    techniques = SCENARIOS[scenario_name]
    logger.info(f"Starting scenario '{scenario_name}': {techniques}")
    run_results: list[dict] = []
    if runner is not None:
        for i, technique_id in enumerate(techniques):
            logger.info(f"Running technique {i+1}/{len(techniques)}: {technique_id}")
            result = runner.run(technique_id)
            run_results.append(result)
            if i < len(techniques) - 1:
                logger.debug(f"Waiting 5s before next technique...")
                time.sleep(5)
        logger.info(
            f"All techniques executed — waiting {_DETECTION_WAIT_S}s "
            f"for Wazuh to ingest alerts..."
        )
        time.sleep(_DETECTION_WAIT_S)
    else:
        logger.warning(
            "No AtomicRunner provided — skipping technique execution. "
            "Querying SIEM for pre-existing alerts only."
        )
    alerts_detected: dict[str, int] = {}
    for technique_id in techniques:
        try:
            agg = siem.aggregate_by_mitre()
            count = agg.get(technique_id, 0)
            alerts_detected[technique_id] = count
        except Exception as exc:
            logger.error(f"SIEM query failed for {technique_id}: {exc}")
            alerts_detected[technique_id] = 0
    detected_count = sum(1 for c in alerts_detected.values() if c > 0)
    detection_rate = round(detected_count / len(techniques), 2) if techniques else 0.0
    result = {
        "scenario":        scenario_name,
        "techniques_run":  techniques,
        "alerts_detected": alerts_detected,
        "detection_rate":  detection_rate,
        "run_results":     run_results,
    }
    logger.info(
        f"Scenario '{scenario_name}' complete: "
        f"{detected_count}/{len(techniques)} techniques detected "
        f"(rate={detection_rate:.0%})"
    )
    return result
