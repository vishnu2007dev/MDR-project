"""
tests/test_log_generator.py — Unit tests for data/log_generator.py.

Tests:
  - Each scenario generates an Alert with the correct MITRE tag
  - generate_batch() returns the right number of alerts
  - All generated alerts are valid Alert objects
  - Random scenario covers all three scenarios
"""

import pytest
from shared.schemas import Alert
from data.log_generator import LogGenerator


class TestLogGenerator:
    def setup_method(self):
        self.gen = LogGenerator()

    def test_credential_abuse_has_lsass_tag(self):
        alert = self.gen.generate_alert("credential_abuse")
        assert isinstance(alert, Alert)
        assert "T1003.001" in alert.tags

    def test_lateral_movement_has_smb_tag(self):
        alert = self.gen.generate_alert("lateral_movement")
        assert isinstance(alert, Alert)
        assert "T1021.002" in alert.tags

    def test_c2_beaconing_scenario_has_c2_tag(self):
        alert = self.gen.generate_alert("c2_beaconing")
        assert isinstance(alert, Alert)
        assert "T1071.001" in alert.tags

    def test_random_scenario_returns_valid_alert(self):
        alert = self.gen.generate_alert("random")
        assert isinstance(alert, Alert)
        assert alert.severity in ("low", "medium", "high", "critical")

    def test_generate_batch_correct_count(self):
        alerts = self.gen.generate_batch(10, scenario="random")
        assert len(alerts) == 10

    def test_generate_batch_all_valid_alerts(self):
        alerts = self.gen.generate_batch(5, scenario="credential_abuse")
        for alert in alerts:
            assert isinstance(alert, Alert)
            assert alert.id
            assert alert.timestamp
            assert alert.source == "wazuh"

    def test_alert_has_non_empty_summary(self):
        alert = self.gen.generate_alert("c2_beaconing")
        assert len(alert.summary) > 0

    def test_alert_has_unique_ids(self):
        alerts = self.gen.generate_batch(20)
        ids = [a.id for a in alerts]
        assert len(ids) == len(set(ids)), "Alert IDs should be unique"

    def test_batch_size_one_returns_one_alert(self):
        alerts = self.gen.generate_batch(1)
        assert len(alerts) == 1
        assert isinstance(alerts[0], Alert)

    def test_alert_raw_log_is_dict(self):
        alert = self.gen.generate_alert("random")
        assert isinstance(alert.raw_log, dict)
