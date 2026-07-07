"""
data/log_generator.py — Synthetic security alert generator.

Produces realistic Alert objects for development and testing without
needing real Wazuh, Zeek, or Suricata infrastructure.

Used by:
    - Agent development (give agents something to reason about)
    - Detection engine testing (verify Sigma/YARA rules match correctly)
    - Dashboard development (populate the UI with plausible data)
    - Test suite (deterministic test data without network calls)

The three scenarios map to real MITRE ATT&CK attack chains:
    credential_abuse  → T1003.001 (LSASS memory dump for passwords)
    lateral_movement  → T1021.002 (SMB/Windows Admin Share movement)
    c2_beaconing      → T1071.001 (C2 over HTTP/HTTPS)
"""

import random
import time
import uuid
from datetime import datetime, timezone
from typing import Iterator

# Import the Alert model — the generator must produce valid Alert objects
# so that everything downstream works without modification
from shared.schemas import Alert


# ── Scenario Templates ────────────────────────────────────────────────────────
# Each template is a dict that defines the fixed parts of an alert for that
# scenario. Variable parts (id, timestamp) are filled in at generation time.
#
# raw_log structure mimics what the real tools actually produce so that
# when you switch to real data, the parsers work without changes.

_TEMPLATES: dict[str, dict] = {

    "credential_abuse": {
        # Scenario: attacker dumps LSASS memory to extract plaintext passwords.
        # Wazuh detects this because LSASS is a protected Windows process and
        # any non-Microsoft process accessing its memory is highly suspicious.
        "source": "wazuh",
        "severity": "high",
        "summary": "LSASS memory access detected — possible credential dumping via Mimikatz",
        "tags": ["T1003.001"],   # MITRE: OS Credential Dumping: LSASS Memory
        "raw_log": {
            "_source": {
                "rule": {
                    "id": "100001",
                    "level": 12,
                    "description": "LSASS memory access detected — possible credential dumping via Mimikatz",
                    "mitre": {"technique": ["T1003.001"]},
                },
                "agent": {"name": "WORKSTATION-01", "ip": "192.168.1.105"},
                "data": {
                    "win": {
                        "eventdata": {
                            "targetImage": "C:\\Windows\\System32\\lsass.exe",
                            "sourceImage": "C:\\Users\\attacker\\mimikatz.exe",
                            "grantedAccess": "0x1fffff",
                        }
                    }
                },
            }
        },
    },

    "lateral_movement": {
        # Scenario: attacker uses Windows Admin Share (\\host\C$) to copy
        # tools or access files on another machine on the network.
        # Zeek detects this as unusual SMB traffic between two workstations
        # (workstations normally don't share files with each other).
        "source": "zeek",
        "severity": "medium",
        "summary": "SMB lateral movement detected — admin share access from non-server host",
        "tags": ["T1021.002"],   # MITRE: Remote Services: SMB/Windows Admin Shares
        "raw_log": {
            "ts": None,          # filled with real timestamp at generation time
            "uid": None,         # filled with UUID at generation time
            "id.orig_h": "192.168.1.105",   # source (compromised workstation)
            "id.resp_h": "192.168.1.110",   # destination (target workstation)
            "id.orig_p": 49152,
            "id.resp_p": 445,                # port 445 = SMB
            "proto": "tcp",
            "service": "smb",
            "duration": 45.3,
            "orig_bytes": 524288,            # 512KB transferred
            "resp_bytes": 2097152,           # 2MB received (file access)
            "conn_state": "SF",              # successful connection
            "history": "ShAdDaFf",
        },
    },

    "c2_beaconing": {
        # Scenario: malware on the victim machine communicates with the
        # attacker's command-and-control (C2) server at regular intervals
        # (beaconing). Suricata fires an alert when it matches a known
        # C2 signature or detects the regular-interval pattern.
        "source": "suricata",
        "severity": "critical",
        "summary": "C2 beaconing detected — regular interval HTTP connections to suspicious external IP",
        "tags": ["T1071.001"],   # MITRE: Application Layer Protocol: Web Protocols
        "raw_log": {
            "event_type": "alert",
            "src_ip": "192.168.1.105",
            "src_port": 54321,
            "dest_ip": "185.220.101.47",   # known Tor exit node / C2 IP
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 2024897,
                "rev": 5,
                "signature": "ET MALWARE CobaltStrike Beacon Activity",
                "category": "Malware Command and Control Activity Detected",
                "severity": 1,
            },
            "http": {
                "hostname": "185.220.101.47",
                "url": "/jquery-3.3.1.min.js",   # C2 disguised as jQuery request
                "http_user_agent": "Mozilla/5.0 (compatible)",
                "status": 200,
                "length": 89,
            },
        },
    },
}


class LogGenerator:
    """
    Produces synthetic but realistic security Alert objects.

    All generated alerts are valid according to shared.schemas.Alert —
    they will pass Pydantic validation and flow through the entire pipeline
    identically to real alerts from Wazuh or Zeek.

    Usage:
        gen = LogGenerator()
        alert  = gen.generate_alert("credential_abuse")
        batch  = gen.generate_batch(20, scenario="random")
        stream = gen.stream(interval=2.0)   # yields one alert every 2 seconds
    """

    # Weighted probabilities for random scenario selection.
    # c2_beaconing is rarer in real environments, so we weight it lower.
    _SCENARIO_WEIGHTS = {
        "credential_abuse": 0.35,
        "lateral_movement": 0.40,
        "c2_beaconing":     0.25,
    }

    def generate_alert(self, scenario: str = "random") -> Alert:
        """
        Generate a single Alert for the given scenario.

        Args:
            scenario: One of 'credential_abuse', 'lateral_movement',
                      'c2_beaconing', or 'random' (picks weighted randomly).

        Returns:
            A fully validated Alert object ready for indexing into OpenSearch
            or passing directly to an agent.

        Raises:
            ValueError: If an unknown scenario name is given.
        """
        # Resolve 'random' to a concrete scenario using weighted selection
        if scenario == "random":
            scenario = random.choices(
                list(self._SCENARIO_WEIGHTS.keys()),
                weights=list(self._SCENARIO_WEIGHTS.values()),
                k=1,
            )[0]

        if scenario not in _TEMPLATES:
            raise ValueError(
                f"Unknown scenario '{scenario}'. "
                f"Choose from: {list(_TEMPLATES.keys())} or 'random'."
            )

        template = _TEMPLATES[scenario]

        # Generate a unique ID for this alert instance
        alert_id = str(uuid.uuid4())

        # Current UTC timestamp — always UTC to avoid timezone ambiguity
        now = datetime.now(timezone.utc)

        # Deep-copy the raw_log and fill in time-varying fields so each
        # generated alert has a unique UID and timestamp
        import copy
        raw = copy.deepcopy(template["raw_log"])

        # Fill in timestamp-dependent fields where the template left None
        if "ts" in raw:
            raw["ts"] = now.timestamp()
        if "uid" in raw:
            raw["uid"] = f"C{alert_id[:8].upper()}"

        # Build and return a validated Alert — Pydantic validates all fields
        return Alert(
            id=alert_id,
            source=template["source"],
            severity=template["severity"],
            timestamp=now,
            raw_log=raw,
            summary=template["summary"],
            tags=list(template["tags"]),  # copy so template isn't mutated
        )

    def generate_batch(self, n: int, scenario: str = "random") -> list[Alert]:
        """
        Generate n alerts in one call.

        Args:
            n:        Number of alerts to generate.
            scenario: Scenario for all alerts, or 'random' for mixed batch.

        Returns:
            List of n validated Alert objects.
        """
        if n <= 0:
            raise ValueError(f"n must be a positive integer, got {n}")

        return [self.generate_alert(scenario) for _ in range(n)]

    def stream(self, interval: float = 1.0) -> Iterator[Alert]:
        """
        Yield one random alert every `interval` seconds indefinitely.

        Simulates a live feed of security events for testing the dashboard's
        real-time update behaviour without needing real infrastructure.

        Args:
            interval: Seconds to wait between each generated alert.

        Yields:
            Alert objects one at a time, forever (until caller stops iterating).
        """
        if interval < 0:
            raise ValueError(f"interval must be >= 0, got {interval}")

        while True:
            yield self.generate_alert("random")
            time.sleep(interval)


# ── __main__ — quick smoke test ───────────────────────────────────────────────
# Run with: python -m data.log_generator
# This lets you verify the generator works before plugging it into the pipeline

if __name__ == "__main__":
    import json

    gen = LogGenerator()
    print("Generating 10 random alerts...\n")

    batch = gen.generate_batch(10, scenario="random")
    for i, alert in enumerate(batch, 1):
        # model_dump() converts the Pydantic model to a plain dict for printing
        d = alert.model_dump()
        # datetime objects aren't JSON-serialisable by default — convert to string
        d["timestamp"] = alert.timestamp.isoformat()
        print(f"[{i:02d}] source={alert.source} severity={alert.severity} "
              f"tags={alert.tags}")
        print(f"      summary: {alert.summary[:80]}...")
        print()

    print(f"All {len(batch)} alerts are valid Alert objects.")
