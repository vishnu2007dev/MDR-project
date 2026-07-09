# sruthi and vishnu
from __future__ import annotations
from shared.schemas import Alert
VALID_TECHNIQUES: frozenset[str] = frozenset({
    "T1078", "T1078.001", "T1078.002", "T1078.003", "T1078.004",
    "T1190", "T1133", "T1566", "T1566.001", "T1566.002",
    "T1059", "T1059.001", "T1059.003", "T1059.005", "T1059.006",
    "T1106", "T1204", "T1204.001", "T1204.002", "T1569", "T1569.002",
    "T1053", "T1053.005", "T1547", "T1547.001", "T1543", "T1543.003",
    "T1136", "T1136.001", "T1136.002",
    "T1548", "T1548.002", "T1134", "T1134.001", "T1055", "T1055.001",
    "T1027", "T1027.001", "T1036", "T1036.005", "T1218", "T1218.011",
    "T1562", "T1562.001", "T1070", "T1070.001", "T1070.004",
    "T1003", "T1003.001", "T1003.002", "T1003.003", "T1003.004",
    "T1110", "T1110.001", "T1110.003", "T1552", "T1552.001",
    "T1069", "T1069.001", "T1069.002", "T1087", "T1087.001",
    "T1083", "T1082", "T1018", "T1016", "T1049", "T1033",
    "T1021", "T1021.001", "T1021.002", "T1021.006", "T1550", "T1550.002",
    "T1534", "T1570",
    "T1005", "T1039", "T1025", "T1113", "T1056", "T1056.001",
    "T1071", "T1071.001", "T1071.004", "T1095", "T1105", "T1132",
    "T1568", "T1573", "T1573.001",
    "T1041", "T1048", "T1048.003", "T1567", "T1567.002",
    "T1486", "T1490", "T1489", "T1529",
    "T0000",
})
ENDPOINT_SYSTEM_PROMPT = """You are a SOC endpoint security analyst. Analyse the alerts and output ONLY a JSON object — no markdown, no extra text.
Output this exact schema:
{"agent_name":"endpoint","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<ip/domain/hash>","type":"<ip|domain|hash>","confidence":<0.0-1.0>,"source":"agent"}]}
Rules: mitre_technique must be a real ATT&CK ID (use T0000 if unsure). confidence is 0.0-1.0. Respond with JSON only."""
NETWORK_SYSTEM_PROMPT = """You are a SOC network security analyst. Analyse the alerts and output ONLY a JSON object — no markdown, no extra text.
Output this exact schema:
{"agent_name":"network","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<ip/domain>","type":"<ip|domain>","confidence":<0.0-1.0>,"source":"agent"}]}
Rules: mitre_technique must be a real ATT&CK ID (use T0000 if unsure). confidence is 0.0-1.0. Respond with JSON only."""
IDENTITY_SYSTEM_PROMPT = """You are a SOC identity and access security analyst. Analyse the alerts and output ONLY a JSON object — no markdown, no extra text.
Output this exact schema:
{"agent_name":"identity","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<ip/account>","type":"<ip|domain>","confidence":<0.0-1.0>,"source":"agent"}]}
Rules: mitre_technique must be a real ATT&CK ID (use T0000 if unsure). confidence is 0.0-1.0. Respond with JSON only."""
INTEL_SYSTEM_PROMPT = """You are a threat intelligence analyst. Correlate the IOCs against known threat actors and output ONLY a JSON object — no markdown, no extra text.
Output this exact schema:
{"agent_name":"intel","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<ip/domain/hash>","type":"<ip|domain|hash>","confidence":<0.0-1.0>,"source":"agent"}]}
Rules: mitre_technique must be a real ATT&CK ID (use T0000 if unsure). confidence is 0.0-1.0. Respond with JSON only."""
def build_alert_prompt(alerts: list[Alert], hypothesis: str = "") -> str:
    if not alerts:
        return "No alerts provided. Return a low-confidence finding indicating insufficient data."
    lines: list[str] = []
    if hypothesis:
        clean_hypothesis = hypothesis.replace("\n", " ").replace("\r", " ")[:300]
        lines.append(f"HUNT HYPOTHESIS: {clean_hypothesis}")
        lines.append("")
    lines.append(f"Alerts ({len(alerts)}):")
    for i, alert in enumerate(alerts, 1):
        clean_summary = alert.summary.replace("\n", " ").replace("\r", " ")[:300]
        safe_tags = [
            t for t in alert.tags
            if len(t) <= 20 and t.replace(".", "").replace("T", "").isdigit()
        ]
        tag_str = f" [{','.join(safe_tags)}]" if safe_tags else ""
        lines.append(
            f"[{i}] {alert.source}|{alert.severity.upper()}{tag_str}: {clean_summary}"
        )
    lines.append("\nRespond with JSON only.")
    return "\n".join(lines)
def build_intel_prompt(iocs: list[dict], hypothesis: str = "") -> str:
    if not iocs:
        return (
            "No IOCs provided by other agents. "
            "Return a low-confidence finding indicating insufficient intelligence data."
        )
    lines: list[str] = []
    if hypothesis:
        clean_hypothesis = hypothesis.replace("\n", " ").replace("\r", " ")[:300]
        lines.append(f"HUNT HYPOTHESIS: {clean_hypothesis}")
        lines.append("")
    lines.append(f"IOCs ({len(iocs)}):")
    for i, ioc in enumerate(iocs, 1):
        clean_value = str(ioc.get("value", ""))[:150].replace("\n", " ")
        ioc_type = str(ioc.get("type", "unknown"))[:20]
        confidence = float(ioc.get("confidence", 0.5))
        lines.append(f"[{i}] {ioc_type.upper()} {clean_value} (conf={confidence:.2f})")
    lines.append("\nRespond with JSON only.")
    return "\n".join(lines)
