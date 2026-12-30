import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import DetectionConfig, analyze_logs
from server import _alerts_to_csv, _csv_safe


class AnalyzerTests(unittest.TestCase):
    def test_mixed_incident_sample_triggers_core_rules(self) -> None:
        text = (ROOT / "samples" / "mixed_incident.log").read_text(encoding="utf-8")
        report = analyze_logs(text, log_format="auto")
        rule_ids = {a["rule_id"] for a in report["alerts"]}

        self.assertGreaterEqual(report["summary"]["total_events"], 20)
        self.assertIn("DEF-AUTH-001", rule_ids)
        self.assertIn("DEF-AUTH-002", rule_ids)
        self.assertIn("DEF-AUTH-003", rule_ids)
        self.assertIn("DEF-WEB-002", rule_ids)
        self.assertIn("DEF-WEB-003", rule_ids)
        self.assertIn("DEF-APP-001", rule_ids)
        self.assertTrue(report["timeline"])
        self.assertTrue(report["top_sources"])

    def test_request_burst_detection(self) -> None:
        lines = [
            f'192.0.2.9 - - [30/Dec/2026:08:00:{i:02d} +0000] "GET /page HTTP/1.1" 200 100 "-" "Browser/1.0"'
            for i in range(12)
        ]
        cfg = DetectionConfig(request_burst_threshold=10, window_minutes=5)
        report = analyze_logs("\n".join(lines), log_format="access", config=cfg)
        rule_ids = {a["rule_id"] for a in report["alerts"]}
        self.assertIn("DEF-WEB-001", rule_ids)

    def test_benign_traffic_no_critical_or_high_alerts(self) -> None:
        text = (
            '192.0.2.1 - - [30/Dec/2026:08:00:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "Mozilla/5.0"\n'
            '192.0.2.1 - - [30/Dec/2026:08:00:05 +0000] "GET /about HTTP/1.1" 200 900 "-" "Mozilla/5.0"\n'
            '192.0.2.2 - - [30/Dec/2026:08:00:10 +0000] "GET /contact HTTP/1.1" 200 750 "-" "Mozilla/5.0"\n'
        )
        report = analyze_logs(text, log_format="access")
        self.assertEqual(report["summary"]["critical_alerts"], 0)
        self.assertEqual(report["summary"]["high_alerts"], 0)

    def test_jsonl_error_spike_and_login_failures(self) -> None:
        text = (ROOT / "samples" / "app_jsonl.log").read_text(encoding="utf-8")
        report = analyze_logs(text, log_format="jsonl")
        rule_ids = {a["rule_id"] for a in report["alerts"]}
        self.assertIn("DEF-AUTH-001", rule_ids)
        self.assertIn("DEF-APP-001", rule_ids)

    def test_csv_formula_neutralization(self) -> None:
        self.assertEqual(_csv_safe("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(_csv_safe("+123"), "'+123")
        self.assertEqual(_csv_safe("@SUM(A1)"), "'@SUM(A1)")
        csv_bytes = _alerts_to_csv([{"id": "ALT-1", "title": "=bad()", "severity": "high"}])
        self.assertIn(b"'=bad()", csv_bytes)

    def test_config_clamping(self) -> None:
        cfg = DetectionConfig.from_dict(
            {"failed_login_threshold": -5, "window_minutes": 99999, "error_ratio_threshold": 5.0}
        )
        self.assertEqual(cfg.failed_login_threshold, 2)
        self.assertEqual(cfg.window_minutes, 1440)
        self.assertEqual(cfg.error_ratio_threshold, 1.0)


if __name__ == "__main__":
    unittest.main()
