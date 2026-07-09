# sruthi and vishnu
from __future__ import annotations
import json
from pathlib import Path
from typing import Any
import yaml
from loguru import logger
from shared.schemas import Alert
try:
    import yara
    _YARA_AVAILABLE = True
except ImportError:
    _YARA_AVAILABLE = False
    logger.warning("yara-python not installed — YARA matching disabled")
_RULES_DIR = Path(__file__).parent / "rules"
_SIGMA_DIR = _RULES_DIR / "sigma"
_YARA_DIR  = _RULES_DIR / "yara"
class RuleEngine:
    def __init__(self) -> None:
        self._sigma_rules: list[dict[str, Any]] = []
        self._load_sigma_rules()
        self._load_yara_rules()
        logger.info(
            f"RuleEngine loaded: {len(self._sigma_rules)} Sigma rules, "
            f"{'YARA enabled' if self._yara_rules else 'YARA disabled'}"
        )
    def match(self, alert: Alert) -> Alert:
        matched_techniques: set[str] = set()
        for rule in self._sigma_rules:
            technique = self._run_sigma_rule(rule, alert)
            if technique:
                matched_techniques.add(technique)
        if self._yara_rules and alert.summary:
            yara_techniques = self._run_yara_rules(alert.summary)
            matched_techniques.update(yara_techniques)
        if not matched_techniques:
            return alert
        new_tags = list(set(alert.tags) | matched_techniques)
        logger.info(
            f"RuleEngine matched alert {alert.id[:8]}: "
            f"new tags={sorted(matched_techniques)}"
        )
        return alert.model_copy(update={"tags": new_tags})
    def match_batch(self, alerts: list[Alert]) -> list[Alert]:
        return [self.match(alert) for alert in alerts]
    def _load_sigma_rules(self) -> None:
        if not _SIGMA_DIR.exists():
            logger.warning(f"Sigma rules directory not found: {_SIGMA_DIR}")
            return
        for rule_file in _SIGMA_DIR.glob("*.yml"):
            try:
                with open(rule_file, encoding="utf-8") as f:
                    rule_data = yaml.safe_load(f)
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
        technique = rule.get("mitre_technique")
        if not technique:
            return None
        if "fields" in rule:
            for field_check in rule["fields"]:
                if self._check_field(alert.raw_log, field_check):
                    return technique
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
        path = field_check.get("path", "")
        operator = field_check.get("operator", "contains")
        values = field_check.get("values", [])
        if not path or not values:
            return False
        field_value = _get_nested(raw_log, path)
        if field_value is None:
            return False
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
    def _load_yara_rules(self) -> None:
        if not _YARA_AVAILABLE:
            return
        if not _YARA_DIR.exists():
            logger.warning(f"YARA rules directory not found: {_YARA_DIR}")
            return
        yar_files = list(_YARA_DIR.glob("*.yar"))
        if not yar_files:
            logger.warning("No .yar files found in YARA rules directory")
            return
        filepaths = {f.stem: str(f) for f in yar_files}
        try:
            self._yara_rules = yara.compile(filepaths=filepaths)
            logger.debug(f"Compiled {len(yar_files)} YARA rule files")
        except yara.Error as exc:
            logger.error(f"YARA compilation failed: {exc}")
            self._yara_rules = None
    def _run_yara_rules(self, text: str) -> list[str]:
        if not self._yara_rules:
            return []
        techniques: list[str] = []
        try:
            matches = self._yara_rules.match(data=text.encode("utf-8", errors="replace"))
            for match in matches:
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
def _get_nested(d: dict[str, Any], path: str) -> Any:
    keys = path.split(".")
    current: Any = d
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
        if current is None:
            return None
    return current
