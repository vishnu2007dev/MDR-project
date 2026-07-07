"""
attack_sim/scenarios.py — MITRE ATT&CK attack scenario definitions.

Each scenario is a named sequence of MITRE ATT&CK technique IDs that
simulate a realistic attack chain. The AtomicRunner executes them in order
with a 5-second delay between techniques.

Why named scenarios instead of individual techniques?
  - Real attacks chain multiple techniques (initial access → persistence → exfiltration)
  - Named scenarios make demos clearer: "I ran credential_abuse, now watch the agents"
  - The detection rate metric becomes: "of 3 techniques in this scenario, agents caught 2"

These three scenarios cover the most common threat patterns your evaluator
will expect to see demonstrated:

  credential_abuse:  Mimikatz-style LSASS dump (T1003.001) + account compromise (T1078)
  lateral_movement:  SMB/PsExec movement (T1021.002) + file copy over SMB (T1570)
  c2_beaconing:      HTTP C2 channel (T1071.001) + raw TCP C2 (T1095)

The run_and_validate() function is the full red/blue loop:
  1. Run the Atomic Red Team techniques (red team)
  2. Wait 90 seconds for Wazuh to ingest the resulting alerts
  3. Query OpenSearch for alerts tagged with those technique IDs
  4. Return a detection rate (0.0–1.0)
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from loguru import logger

if TYPE_CHECKING:
    from siem.opensearch_client import OpenSearchClient

# Each scenario maps a name to a list of MITRE ATT&CK technique IDs
# run in sequence with a 5-second delay between each
SCENARIOS: dict[str, list[str]] = {
    "credential_abuse": [
        "T1003.001",   # OS Credential Dumping: LSASS Memory
        "T1078",       # Valid Accounts
    ],
    "lateral_movement": [
        "T1021.002",   # Remote Services: SMB/Windows Admin Shares
        "T1570",       # Lateral Tool Transfer
    ],
    "c2_beaconing": [
        "T1071.001",   # Application Layer Protocol: Web Protocols
        "T1095",       # Non-Application Layer Protocol (raw TCP)
    ],
}

# How long to wait after running techniques before querying for detections
# Wazuh typically takes 30–60 seconds to ingest and process alerts
_DETECTION_WAIT_S = 90


def run_and_validate(
    scenario_name: str,
    siem: "OpenSearchClient",
    runner=None,
) -> dict:
    """
    Execute an attack scenario and measure how many techniques were detected.

    This is the full red/blue evaluation loop:
      Red team:  AtomicRunner executes MITRE techniques on this machine
      Wait:      Give Wazuh time to ingest and process the resulting events
      Blue team: Query OpenSearch for alerts tagged with those technique IDs

    Args:
        scenario_name: One of SCENARIOS.keys().
        siem:          OpenSearchClient instance to query for detections.
        runner:        AtomicRunner instance. If None, techniques are skipped
                       and only the SIEM query is performed (safe/dry-run mode).

    Returns:
        Dict with keys:
          scenario         (str)   — the scenario name
          techniques_run   (list)  — MITRE IDs that were executed
          alerts_detected  (dict)  — {technique_id: count_of_alerts}
          detection_rate   (float) — fraction of techniques that generated alerts
          run_results      (list)  — raw AtomicRunner results per technique
    """
    if scenario_name not in SCENARIOS:
        logger.error(f"Unknown scenario '{scenario_name}'. Available: {list(SCENARIOS.keys())}")
        return {"error": f"Unknown scenario: {scenario_name}"}

    techniques = SCENARIOS[scenario_name]
    logger.info(f"Starting scenario '{scenario_name}': {techniques}")

    run_results: list[dict] = []

    if runner is not None:
        # Execute each technique with a pause between them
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

    # Query OpenSearch for alerts tagged with each technique ID
    alerts_detected: dict[str, int] = {}
    for technique_id in techniques:
        try:
            # aggregate_by_mitre() returns {technique_id: count}
            agg = siem.aggregate_by_mitre()
            count = agg.get(technique_id, 0)
            alerts_detected[technique_id] = count
        except Exception as exc:
            logger.error(f"SIEM query failed for {technique_id}: {exc}")
            alerts_detected[technique_id] = 0

    # Detection rate: fraction of techniques that generated at least one alert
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
