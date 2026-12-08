import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import otel_finops_guard  # noqa: E402


class TestOtelFinOpsGuard(unittest.TestCase):
    def test_hardened_collector_scores_100(self) -> None:
        cfg = (ROOT / "samples" / "hardened_otel_collector.yaml").read_text(encoding="utf-8")
        report = otel_finops_guard.audit_otel_yaml(cfg)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "FINOPS_OPTIMIZED")
        self.assertEqual(report["findingCount"], 0)

    def test_costly_collector_catches_7_risks(self) -> None:
        cfg = (ROOT / "samples" / "costly_otel_collector.yaml").read_text(encoding="utf-8")
        report = otel_finops_guard.audit_otel_yaml(cfg)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {"OTEL-001", "OTEL-003", "OTEL-004", "OTEL-005", "OTEL-006", "OTEL-007", "OTEL-008"}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "COST_LEAK_RISK")

    def test_misordered_memory_limiter_triggers_otel_002(self) -> None:
        cfg = """
        service:
          pipelines:
            metrics:
              receivers: [otlp]
              processors: [batch, memory_limiter]
              exporters: [otlphttp]
        """
        report = otel_finops_guard.audit_otel_yaml(cfg)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("OTEL-002", rule_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
