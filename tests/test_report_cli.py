import tempfile
import unittest
from pathlib import Path

from threat_monitor.cli import main
from threat_monitor.detectors import detect
from threat_monitor.parser import parse_file, parse_lines
from threat_monitor.report import render_html, summarise

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample.log"


class TestSampleAndReport(unittest.TestCase):
    def test_sample_log_triggers_all_four_detectors(self):
        result = parse_file(SAMPLE)
        self.assertEqual(result.skipped, 2)
        incidents = detect(result.events)
        self.assertEqual({i.kind for i in incidents},
                         {"brute_force", "port_scan", "off_hours", "not_found_probing"})
        # Sorted by severity desc.
        self.assertEqual([i.severity for i in incidents],
                         sorted((i.severity for i in incidents), reverse=True))

    def test_text_summary_and_html_escaping(self):
        evil = ["2026-01-05T13:0%d:10Z 203.0.113.99 HTTP port=443 path=/<script> status=404" % i
                for i in range(6)]
        incidents = detect(parse_lines(evil).events)
        self.assertIn("not_found_probing", summarise(incidents, 6, 0))
        page = render_html(incidents, 6, 0, source="x.log")
        self.assertIn("<table>", page)
        self.assertNotIn("/<script>", page)  # log-derived path is escaped
        self.assertIn("No incidents", summarise([], 0, 0))


class TestCli(unittest.TestCase):
    def test_cli_on_sample_and_html_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            self.assertEqual(main([str(SAMPLE), "--html", str(out)]), 0)
            self.assertIn("Incident Report", out.read_text(encoding="utf-8"))

    def test_cli_missing_file_returns_2(self):
        self.assertEqual(main(["/nonexistent/nope.log"]), 2)

    def test_cli_bad_allowlist_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "allow.txt"
            bad.write_text("not-an-ip\n", encoding="utf-8")
            self.assertEqual(main([str(SAMPLE), "--allowlist", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
