"""
detection/rule_engine.py — Sigma and YARA rule matching engine.

This module sits between raw alerts and the AI agents. It runs fast,
deterministic pattern-matching rules BEFORE the LLM sees the data:

  1. YARA rules scan the alert's summary text for known-bad strings
     (e.g. "mimikatz", "-EncodedCommand").
  2. Sigma rules check structured fields in the alert's raw_log dict
     (e.g. TargetImage ending with 'lsass.exe').

If a rule fires, its MITRE technique ID is added to alert.tags.
This pre-tagging means:
  - Agents receive a head-start hint ("T1003.001 already matched")
  - The verdict engine can use rule hits as high-confidence signals
  - Matches appear on the Streamlit dashboard before LLM analysis completes

Why both Sigma AND YARA?
  - Sigma is designed for structured log fields (OpenSearch, Splunk)
  - YARA is designed for text/binary pattern matching
  - Together they cover both structured and unstructured alert content

Important: rule matches are additive and non-blocking.
  - If no rules match, the alert still flows to agents (LLM may catch it)
  - If YARA compilation fails, the engine logs an error and continues
  - Rule failures never stop a hunt
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from loguru import logger

from shared.schemas import Alert

# yara-python: compile .yar files into fast binary matchers
# Import guard: if yara-python is not installed, engine runs Sigma-only
try:
    import yara
    _YARA_AVAILABLE = True
except ImportError:
    _YARA_AVAILABLE = False
    logger.warning("yara-python not installed — YARA matching disabled")


# ── Rule directory paths ───────────────────────────────────────────────────────
_RULES_DIR = Path(__file__).parent / "rules"
_SIGMA_DIR = _RULES_DIR / "sigma"
_YARA_DIR  = _RULES_DIR / "yara"


class RuleEngine:
    """
    Loads Sigma YAML and YARA .yar rule files at startup, then matches
    them against Alert objects in real time.

    Usage:
        engine = RuleEngine()
        tagged_alert = engine.match(alert)
        # tagged_alert.tags now contains any matched MITRE technique IDs
    """

    def __init__(self) -> None:
        """
        Load all rule files from the rules/ directory at construction time.

        Why at construction time?
          - Loading rule files is slow (disk I/O + YARA compilation)
          - We pay that cost once at startup, not on every alert
          - The compiled YARA rules sit in memory and match in microseconds
        """
        self._sigma_rules: list[dict[str, Any]] = []
        self._yara_rules: Any = None    # compiled yara.Rules object

        self._load_sigma_rules()
        self._load_yara_rules()

        logger.info(
            f"RuleEngine loaded: {len(self._sigma_rules)} Sigma rules, "
            f"{'YARA enabled' if self._yara_rules else 'YARA disabled'}"
        )

    def match(self, alert: Alert) -> Alert:
        """
        Run all loaded rules against a single alert.

        DOES NOT modify the original alert — returns a new Alert with updated
        tags list. This keeps data immutable through the pipeline.

        Args:
            alert: The incoming Alert to check.

        Returns:
            A copy of the alert with any matched technique IDs appended to tags.
            If no rules match, returns the original alert unchanged.
        """
        matched_techniques: set[str] = set()

        # Run Sigma rules (check raw_log fields and summary keywords)
        for rule in self._sigma_rules:
            technique = self._run_sigma_rule(rule, alert)
            if technique:
                matched_techniques.add(technique)

        # Run YARA rules (scan summary text)
        if self._yara_rules and alert.summary:
            yara_techniques = self._run_yara_rules(alert.summary)
            matched_techniques.update(yara_techniques)

        if not matched_techniques:
            return alert

        # Merge matched techniques into existing tags (deduplicated)
        new_tags = list(set(alert.tags) | matched_techniques)

        logger.info(
            f"RuleEngine matched alert {alert.id[:8]}: "
            f"new tags={sorted(matched_techniques)}"
        )

        # Return a new Alert with updated tags (Pydantic model_copy is immutable-safe)
        return alert.model_copy(update={"tags": new_tags})

    def match_batch(self, alerts: list[Alert]) -> list[Alert]:
        """
        Run rules against a list of alerts.

        Args:
            alerts: List of Alert objects.

        Returns:
            List of Alert objects with updated tags.
        """
        return [self.match(alert) for alert in alerts]

    # ── Sigma ────────────────────────────────────────────────────────────────

    def _load_sigma_rules(self) -> None:
        """
        Parse all .yml files in detection/rules/sigma/ into dicts.

        We read the custom 'x-soc-engine' section from each rule file, which
        contains our engine-specific matching instructions. The standard Sigma
        fields (title, status, etc.) are metadata only — we don't execute the
        full Sigma DSL (that would require sigma-cli to convert to OpenSearch
        DSL first).
        """
        if not _SIGMA_DIR.exists():
            logger.warning(f"Sigma rules directory not found: {_SIGMA_DIR}")
            return

        for rule_file in _SIGMA_DIR.glob("*.yml"):
            try:
                with open(rule_file, encoding="utf-8") as f:
                    rule_data = yaml.safe_load(f)

                # Only process rules with our custom engine section
                if "x-soc-engine" not in rule_data:
                    logger.debug(f"Sigma rule {rule_file.name} has no x-soc-engine section, skipping")
                    continue

                engine_config = rule_data["x-soc-engine"]
                engine_config["_title"] = rule_data.get("title", rule_file.stem)
                self._sigma_rules.append(engine_config)
                logger.debug(f"Loaded Sigma rule: {rule_data.get('title', rule_file.name)}")

            except (yaml.YAMLError, KeyError) as exc:
                logger.error(f"Failed to load Sigma rule {rule_file}: {exc}")

    def _run_sigma_rule(
        self,
        rule: dict[str, Any],
        alert: Alert,
    ) -> str | None:
        """
        Check if a single Sigma rule matches the alert.

        Supports two matching strategies defined in x-soc-engine:
          1. 'fields': check specific paths in raw_log (e.g. TargetImage)
          2. 'summary_keywords': check if any keyword appears in alert.summary

        Returns the MITRE technique ID if matched, None otherwise.
        """
        technique = rule.get("mitre_technique")
        if not technique:
            return None

        # Strategy 1: field-based matching in raw_log
        if "fields" in rule:
            for field_check in rule["fields"]:
                if self._check_field(alert.raw_log, field_check):
                    return technique

        # Strategy 2: keyword matching in summary text
        if "summary_keywords" in rule:
            summary_lower = alert.summary.lower()
            if any(kw.lower() in summary_lower for kw in rule["summary_keywords"]):
                return technique

        return None

    @staticmethod
    def _check_field(
        raw_log: dict[str, Any],
        field_check: dict[str, Any],
    ) -> bool:
        """
        Navigate a dot-separated path through raw_log and apply a comparison.

        Args:
            raw_log:     The raw_log dict from an Alert.
            field_check: Dict with 'path', 'operator', and 'values' keys.

        Returns:
            True if the field exists and the operator condition is met.

        Example:
            path = "_source.data.win.eventdata.targetImage"
            operator = "endswith"
            values = ["lsass.exe"]
            → navigates raw_log["_source"]["data"]["win"]["eventdata"]["targetImage"]
              and checks if the value ends with "lsass.exe"
        """
        path = field_check.get("path", "")
        operator = field_check.get("operator", "contains")
        values = field_check.get("values", [])

        if not path or not values:
            return False

        # Navigate the nested dict using the dot-separated path
        field_value = _get_nested(raw_log, path)
        if field_value is None:
            return False

        # Convert to string for comparison (field may be int like port 445)
        field_str = str(field_value).lower()

        for val in values:
            val_lower = str(val).lower()
            if operator == "contains" and val_lower in field_str:
                return True
            if operator == "endswith" and field_str.endswith(val_lower):
                return True
            if operator == "startswith" and field_str.startswith(val_lower):
                return True
            if operator == "equals" and field_str == val_lower:
                return True

        return False

    # ── YARA ──────────────────────────────────────────────────────────────────

    def _load_yara_rules(self) -> None:
        """
        Compile all .yar files in detection/rules/yara/ into a single
        compiled YARA ruleset.

        Why compile all rules together?
          - yara.compile() with multiple files produces one compiled Rules object
          - Scanning a string against 50 rules is still a single operation
          - The compiled ruleset stays in memory — no disk reads on match()
        """
        if not _YARA_AVAILABLE:
            return

        if not _YARA_DIR.exists():
            logger.warning(f"YARA rules directory not found: {_YARA_DIR}")
            return

        yar_files = list(_YARA_DIR.glob("*.yar"))
        if not yar_files:
            logger.warning("No .yar files found in YARA rules directory")
            return

        # Build a file dict mapping a namespace to each .yar file path
        # Namespace = filename stem — used to identify which rule fired
        filepaths = {f.stem: str(f) for f in yar_files}

        try:
            self._yara_rules = yara.compile(filepaths=filepaths)
            logger.debug(f"Compiled {len(yar_files)} YARA rule files")
        except yara.Error as exc:
            logger.error(f"YARA compilation failed: {exc}")
            self._yara_rules = None

    def _run_yara_rules(self, text: str) -> list[str]:
        """
        Scan a text string with all compiled YARA rules.

        Returns a list of MITRE technique IDs from matched rules.
        Only returns techniques defined in the rule's 'meta.mitre_technique'.

        Args:
            text: The string to scan (typically alert.summary).

        Returns:
            List of matched technique IDs (may be empty).
        """
        if not self._yara_rules:
            return []

        techniques: list[str] = []
        try:
            matches = self._yara_rules.match(data=text.encode("utf-8", errors="replace"))
            for match in matches:
                # Extract the MITRE technique from the rule's meta section
                technique = match.meta.get("mitre_technique")
                if technique:
                    techniques.append(technique)
                    logger.debug(
                        f"YARA match: rule={match.rule} "
                        f"technique={technique}"
                    )
        except yara.Error as exc:
            logger.error(f"YARA scan error: {exc}")

        return techniques


# ── Utility ───────────────────────────────────────────────────────────────────

def _get_nested(d: dict[str, Any], path: str) -> Any:
    """
    Safely retrieve a value from a nested dict using a dot-separated path.

    Args:
        d:    The dict to navigate.
        path: Dot-separated key path (e.g. "_source.data.win.eventdata.targetImage").

    Returns:
        The value at the path, or None if any key is missing.

    Example:
        _get_nested({"a": {"b": {"c": "found"}}}, "a.b.c") → "found"
        _get_nested({"a": {}}, "a.b.c") → None
    """
    keys = path.split(".")
    current: Any = d

    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
        if current is None:
            return None

    return current
