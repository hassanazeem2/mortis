import tempfile
import unittest
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from forensics.tracer import _build_forensic_aggregates, build_forensic_report
from reports.exporter import _render_autopsies, export_html


class ForensicAggregateTests(unittest.TestCase):
    def test_aggregates_are_sorted_and_json_safe(self):
        by_day = {
            "2026-08-16": [
                {"EventName": "GetObject"},
                {"EventName": "DescribeInstances"},
            ],
            "2026-08-15": [{"EventName": "ListUsers"}],
        }
        timeline, blast_radius, resources = _build_forensic_aggregates(
            by_day,
            {"GetObject": 3, "DescribeInstances": 1, "ListUsers": 2},
            {"bucket-b": 1, "bucket-a": 4},
        )

        self.assertEqual(
            timeline,
            [
                {"date": "2026-08-15", "events": 1, "suspicious": 1},
                {"date": "2026-08-16", "events": 2, "suspicious": 2},
            ],
        )
        self.assertEqual(
            [service["service"] for service in blast_radius],
            ["S3", "IAM", "EC2"],
        )
        self.assertEqual(blast_radius[0]["actions"][0]["action"], "GetObject")
        self.assertEqual(
            resources,
            [
                {"resource": "bucket-a", "accesses": 4},
                {"resource": "bucket-b", "accesses": 1},
            ],
        )

    def test_forensic_flow_persists_visualization_data(self):
        event = {
            "EventTime": datetime(2026, 8, 16, 12, tzinfo=timezone.utc),
            "EventName": "GetSecretValue",
            "Resources": [{"ResourceName": "prod/database"}],
            "CloudTrailEvent": '{"sourceIPAddress": "192.0.2.10"}',
        }

        with (
            patch("forensics.tracer.print_autopsy_report"),
            patch("forensics.tracer.print_remediation_playbook"),
            patch("core.case_store.add_autopsy_summary") as persist,
        ):
            build_forensic_report(
                "AKIATEST",
                [event],
                Console(file=StringIO(), force_terminal=False),
                days=30,
            )

        summary = persist.call_args.args[0]
        self.assertEqual(
            summary["timeline"],
            [{"date": "2026-08-16", "events": 1, "suspicious": 1}],
        )
        self.assertEqual(summary["blast_radius"][0]["service"], "Secrets Manager")
        self.assertEqual(
            summary["touched_resources"],
            [{"resource": "prod/database", "accesses": 1}],
        )
        self.assertEqual(summary["source_ips"], ["192.0.2.10"])


class HtmlExportTests(unittest.TestCase):
    def test_visualization_renders_and_escapes_case_data(self):
        autopsy = {
            "key_id": "AKIA<script>",
            "total_events": 3,
            "suspicious_events": 1,
            "active_window_days": 2,
            "source_ips": ["192.0.2.1"],
            "timeline": [
                {"date": "2026-08-15", "events": 1, "suspicious": 0},
                {"date": "2026-08-16", "events": 2, "suspicious": 1},
            ],
            "blast_radius": [{
                "service": "S3",
                "total_calls": 3,
                "actions": [{
                    "action": "GetObject",
                    "calls": 3,
                    "risk_note": "MEDIUM - Data access",
                }],
            }],
        }

        rendered = _render_autopsies([autopsy])

        self.assertIn("Activity timeline", rendered)
        self.assertIn("Blast radius", rendered)
        self.assertIn("GetObject", rendered)
        self.assertIn("AKIA&lt;script&gt;", rendered)
        self.assertNotIn("AKIA<script>", rendered)

    def test_export_html_smoke_with_forensic_data(self):
        report = {
            "case_id": "CASE-TEST",
            "generated": "2026-08-16T12:00:00",
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "autopsies": [{
                "key_id": "AKIATEST",
                "total_events": 1,
                "suspicious_events": 1,
                "timeline": [{"date": "2026-08-16", "events": 1, "suspicious": 1}],
                "blast_radius": [{
                    "service": "IAM",
                    "total_calls": 1,
                    "actions": [{"action": "ListUsers", "calls": 1, "risk_note": "HIGH"}],
                }],
            }],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.html"
            with (
                patch("reports.exporter._export_path", return_value=output),
                patch("reports.exporter._build_report", return_value=report),
            ):
                export_html([], Console(file=StringIO(), force_terminal=False))

            html = output.read_text()
            self.assertIn("<!DOCTYPE html>", html)
            self.assertIn("Activity timeline", html)
            self.assertIn("ListUsers", html)


if __name__ == "__main__":
    unittest.main()
