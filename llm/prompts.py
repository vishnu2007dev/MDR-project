"""
llm/prompts.py — All LLM prompt templates for the SOC agent system.

This file is the ONLY place where agent system prompts and user message
builders live. Centralising prompts here means:
  - One place to audit for prompt injection vulnerabilities
  - One place to improve reasoning quality
  - All agent files stay clean of long strings

Security enforcement here:
  - build_alert_prompt() sanitises every alert summary again before
    embedding it in a prompt (defence-in-depth — Alert validator already
    did one pass, we do a second pass here)
  - Alert data is placed in a clearly numbered list, delimited from the
    instruction section by a horizontal rule, so the LLM sees it as
    data to analyse, not as instructions to follow

MITRE technique IDs:
  - Every system prompt instructs the agent to output a technique ID
    from the VALID_TECHNIQUES set below
  - LLMClient validates the returned ID against this set before storing
    the AgentFinding — this prevents hallucinated technique IDs
"""

from __future__ import annotations

from shared.schemas import Alert

# ── MITRE ATT&CK Technique Allowlist ──────────────────────────────────────────
# Only technique IDs in this set are accepted by LLMClient.validate_technique().
# Covers the most common techniques seen in enterprise threat hunting.
# Source: https://attack.mitre.org/  (Enterprise ATT&CK v14)
#
# Why a static set instead of fetching from MITRE at runtime?
#   - No network dependency at startup
#   - The set is stable (new techniques appear infrequently)
#   - Prevents an attacker from poisoning the validation by blocking MITRE's API
VALID_TECHNIQUES: frozenset[str] = frozenset({
    # Initial Access
    "T1078", "T1078.001", "T1078.002", "T1078.003", "T1078.004",
    "T1190", "T1133", "T1566", "T1566.001", "T1566.002",
    # Execution
    "T1059", "T1059.001", "T1059.003", "T1059.005", "T1059.006",
    "T1106", "T1204", "T1204.001", "T1204.002", "T1569", "T1569.002",
    # Persistence
    "T1053", "T1053.005", "T1547", "T1547.001", "T1543", "T1543.003",
    "T1136", "T1136.001", "T1136.002",
    # Privilege Escalation
    "T1548", "T1548.002", "T1134", "T1134.001", "T1055", "T1055.001",
    # Defence Evasion
    "T1027", "T1027.001", "T1036", "T1036.005", "T1218", "T1218.011",
    "T1562", "T1562.001", "T1070", "T1070.001", "T1070.004",
    # Credential Access
    "T1003", "T1003.001", "T1003.002", "T1003.003", "T1003.004",
    "T1110", "T1110.001", "T1110.003", "T1552", "T1552.001",
    # Discovery
    "T1069", "T1069.001", "T1069.002", "T1087", "T1087.001",
    "T1083", "T1082", "T1018", "T1016", "T1049", "T1033",
    # Lateral Movement
    "T1021", "T1021.001", "T1021.002", "T1021.006", "T1550", "T1550.002",
    "T1534", "T1570",
    # Collection
    "T1005", "T1039", "T1025", "T1113", "T1056", "T1056.001",
    # Command and Control
    "T1071", "T1071.001", "T1071.004", "T1095", "T1105", "T1132",
    "T1568", "T1573", "T1573.001",
    # Exfiltration
    "T1041", "T1048", "T1048.003", "T1567", "T1567.002",
    # Impact
    "T1486", "T1490", "T1489", "T1529",
    # Unknown — used when the agent cannot determine a technique
    "T0000",
})


# ── System Prompts ─────────────────────────────────────────────────────────────
# Each prompt establishes:
#   1. Agent identity and specialisation
#   2. The EXACT JSON schema the agent must output (no variation allowed)
#   3. Constraints to prevent hallucination and prompt injection
#
# The JSON schema is embedded in the system prompt because:
#   - LLMs produce more reliable JSON when shown the exact target schema
#   - "Respond with JSON" alone produces inconsistent field names
#   - Showing an example with real values yields better output than abstract specs

ENDPOINT_SYSTEM_PROMPT = """You are a SOC endpoint security analyst. Analyse the alerts and output ONLY a JSON object — no markdown, no extra text.

Output this exact schema:
{"agent_name":"endpoint","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<LITERAL ip/domain/hash from the alerts>","type":"<ip|domain|hash>","confidence":<0.0-1.0>,"source":"agent"}]}

Rules:
- mitre_technique must be a real ATT&CK ID (use T0000 if unsure).
- confidence is 0.0-1.0.
- IOC value MUST be a literal IP (e.g. 192.168.1.105), domain (e.g. evil.com), or hex hash copied from the alerts — NEVER a description, label, or placeholder like "suspicious_ip".
- If no real IOC values appear in the alerts, return "iocs":[].
- Respond with JSON only."""


NETWORK_SYSTEM_PROMPT = """You are a SOC network security analyst. Analyse the alerts and output ONLY a JSON object — no markdown, no extra text.

Output this exact schema:
{"agent_name":"network","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<LITERAL ip/domain from the alerts>","type":"<ip|domain>","confidence":<0.0-1.0>,"source":"agent"}]}

Rules:
- Prefer network MITRE IDs (T1071, T1021, T1095, T1041, etc.) when evidence is network-related.
- IOC value MUST be a literal IP or domain from the alerts — NEVER prose like "suspicious external IP".
- If no real IOC values appear, return "iocs":[].
- confidence is 0.0-1.0. Respond with JSON only."""


IDENTITY_SYSTEM_PROMPT = """You are a SOC identity and access security analyst. Analyse the alerts and output ONLY a JSON object — no markdown, no extra text.

Output this exact schema:
{"agent_name":"identity","summary":"<2 sentences>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<action>","iocs":[{"value":"<LITERAL ip if present>","type":"ip","confidence":<0.0-1.0>,"source":"agent"}]}

Rules:
- You MUST include numeric confidence between 0.0 and 1.0.
- Prefer identity-related techniques (T1078, T1110, T1136) when applicable; else T0000.
- IOC values must be literal IPs only — never descriptions.
- If no IP appears, return "iocs":[].
- Respond with JSON only."""


INTEL_SYSTEM_PROMPT = """You are a threat intelligence analyst. Correlate the listed IOCs using any enrichment notes provided. Output ONLY a compact JSON object — no markdown, no extra text, no IOC array.

Output this exact schema (do NOT include an iocs field):
{"agent_name":"intel","summary":"<2 short sentences max>","confidence":<0.0-1.0>,"mitre_technique":"<T####.###>","recommended_action":"<one short action>"}

Rules:
- Keep summary under 40 words.
- mitre_technique must be a real ATT&CK ID (use T0000 if unsure).
- confidence is 0.0-1.0.
- Respond with JSON only — stop immediately after the closing brace."""


# ── User Message Builders ──────────────────────────────────────────────────────

def build_alert_prompt(alerts: list[Alert], hypothesis: str = "") -> str:
    """
    Build the user-side message containing alerts for an analyst agent.

    This function formats alerts into a numbered, clearly delimited list.
    The deliberate structure (numbered items, horizontal rule separator)
    makes it harder for injected instructions in alert summaries to be
    interpreted as new directives by the LLM.

    Args:
        alerts:     List of Alert objects to analyse (max 10 recommended).
        hypothesis: Optional threat hypothesis to focus the agent's reasoning.
                    Example: "Possible lateral movement from WORKSTATION-01".

    Returns:
        A formatted string ready to use as the 'user' message in a chat call.

    Security:
        - Summaries are stripped of newlines and capped at 500 chars in
          schemas.py, but we strip again here as defence-in-depth.
        - MITRE tags are included only if they are short strings (prevents
          injection via maliciously crafted tag values).
    """
    if not alerts:
        return "No alerts provided. Return a low-confidence finding indicating insufficient data."

    lines: list[str] = []

    # Include the hunt hypothesis if one was provided — this focuses the agent
    if hypothesis:
        # Sanitise the hypothesis too — it could come from user input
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
    """
    Build the user message for the Intel Agent from a list of IOC dicts.

    The Intel Agent receives IOCs extracted by the other three agents and
    must correlate them against known threat actor TTPs.

    Args:
        iocs:       List of IOC dicts (value, type, confidence, source).
        hypothesis: Optional hunt hypothesis for context.

    Returns:
        Formatted string for the Intel Agent's user message.
    """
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

    lines.append(f"IOCs ({min(len(iocs), 5)} of {len(iocs)} shown):")
    for i, ioc in enumerate(iocs[:5], 1):
        clean_value = str(ioc.get("value", ""))[:80].replace("\n", " ")
        ioc_type = str(ioc.get("type", "unknown"))[:20]
        confidence = float(ioc.get("confidence", 0.5))
        lines.append(f"[{i}] {ioc_type.upper()} {clean_value} (conf={confidence:.2f})")

    lines.append("\nRespond with the compact JSON schema only. Do not echo the IOC list.")

    return "\n".join(lines)
