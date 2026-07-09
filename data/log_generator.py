# sruthi and vishnu
import random
import time
import uuid
from datetime import datetime, timezone
from typing import Iterator
from shared.schemas import Alert
_TEMPLATES: dict[str, dict] = {
    "credential_abuse": {
        "source": "wazuh",
        "severity": "high",
        "summary": "LSASS memory access detected — possible credential dumping via Mimikatz",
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
        "source": "zeek",
        "severity": "medium",
        "summary": "SMB lateral movement detected — admin share access from non-server host",
        "raw_log": {
            "id.orig_p": 49152,
            "proto": "tcp",
            "service": "smb",
            "duration": 45.3,
            "history": "ShAdDaFf",
        },
    },
    "c2_beaconing": {
        "source": "suricata",
        "severity": "critical",
        "summary": "C2 beaconing detected — regular interval HTTP connections to suspicious external IP",
        "raw_log": {
            "event_type": "alert",
            "src_ip": "192.168.1.105",
            "src_port": 54321,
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
                "http_user_agent": "Mozilla/5.0 (compatible)",
                "status": 200,
                "length": 89,
            },
        },
    },
}
class LogGenerator:
    _SCENARIO_WEIGHTS = {
        "credential_abuse": 0.35,
        "lateral_movement": 0.40,
        "c2_beaconing":     0.25,
    }
    def generate_alert(self, scenario: str = "random") -> Alert:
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
        alert_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        import copy
        raw = copy.deepcopy(template["raw_log"])
        if "ts" in raw:
            raw["ts"] = now.timestamp()
        if "uid" in raw:
            raw["uid"] = f"C{alert_id[:8].upper()}"
        return Alert(
            id=alert_id,
            source=template["source"],
            severity=template["severity"],
            timestamp=now,
            raw_log=raw,
            summary=template["summary"],
        )
    def generate_batch(self, n: int, scenario: str = "random") -> list[Alert]:
        if n <= 0:
            raise ValueError(f"n must be a positive integer, got {n}")
        return [self.generate_alert(scenario) for _ in range(n)]
    def stream(self, interval: float = 1.0) -> Iterator[Alert]:
        if interval < 0:
            raise ValueError(f"interval must be >= 0, got {interval}")
        while True:
            yield self.generate_alert("random")
            time.sleep(interval)
if __name__ == "__main__":
    import json
    gen = LogGenerator()
    print("Generating 10 random alerts...\n")
    batch = gen.generate_batch(10, scenario="random")
    for i, alert in enumerate(batch, 1):
        d = alert.model_dump()
        d["timestamp"] = alert.timestamp.isoformat()
        print(f"[{i:02d}] source={alert.source} severity={alert.severity} "
              f"tags={alert.tags}")
        print(f"      summary: {alert.summary[:80]}...")
        print()
    print(f"All {len(batch)} alerts are valid Alert objects.")
