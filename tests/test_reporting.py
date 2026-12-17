import tempfile
import unittest
from pathlib import Path

from inclusionguard.reporting import render_html_report, write_html_report


class ReportingTests(unittest.TestCase):
    def test_report_html_escapes_untrusted_strings(self):
        report = {"target": "https://example.test/?q=<script>", "requests_sent": 3,
                  "findings": [{"evidence": "<img src=x onerror=alert(1)>"}]}
        html = render_html_report(report)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;", html)

    def test_html_report_writes_parent_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "report.html"
            write_html_report({"target": "https://example.test", "requests_sent": 0}, path)
            self.assertTrue(path.is_file())
            self.assertIn("InclusionGuard", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
