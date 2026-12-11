import unittest
from unittest.mock import patch

from inclusionguard.scanner import InclusionScanner, ScopeError


class ScannerUnitTests(unittest.TestCase):
    def test_parameter_substitution_preserves_other_query_pairs(self):
        out = InclusionScanner._with_parameter("https://example.test/page?a=1&file=old", "file", "/tmp/canary")
        self.assertIn("a=1", out)
        self.assertIn("file=%2Ftmp%2Fcanary", out)
        self.assertNotIn("old", out)

    def test_out_of_origin_links_are_ignored(self):
        s = InclusionScanner(
            base_url="https://app.example.test/", allowed_hosts=["app.example.test"],
            mode="lfi", parameters=["file"], lfi_canary_path="/srv/app/canary.txt",
            lfi_marker="UNIQUE_CANARY_MARKER_123",
        )
        self.assertIsNone(s._absolute_same_origin("https://elsewhere.example/", s.base.geturl()))

    def test_base_host_must_be_allowlisted(self):
        with self.assertRaises(ScopeError):
            InclusionScanner(
                base_url="https://app.example.test/", allowed_hosts=["example.test"],
                mode="lfi", parameters=["file"], lfi_canary_path="/srv/app/canary.txt",
                lfi_marker="UNIQUE_CANARY_MARKER_123",
            )

    def test_parent_traversal_not_allowed_in_canary_path(self):
        with self.assertRaises(ValueError):
            InclusionScanner(
                base_url="https://app.example.test/", allowed_hosts=["app.example.test"],
                mode="lfi", parameters=["file"], lfi_canary_path="/srv/../etc/passwd",
                lfi_marker="UNIQUE_CANARY_MARKER_123",
            )

    def test_scan_reports_only_exact_canary_marker_and_redacts_value(self):
        marker = "UNIQUE_CANARY_MARKER_123"
        scanner = InclusionScanner(
            base_url="https://app.example.test/", allowed_hosts=["app.example.test"],
            mode="lfi", parameters=["file"], lfi_canary_path="/srv/app/canary.txt",
            lfi_marker=marker, delay=0,
        )
        scanner._discover = lambda summary: (["https://app.example.test/view"], {"https://app.example.test/view": set()})

        def fake_request(url):
            return (200, "text/html", marker.encode("utf-8"))

        with patch.object(scanner, "_request", side_effect=fake_request):
            result = scanner.scan()
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].parameter, "file")
        self.assertIn("CANARY_REDACTED", result.findings[0].url)
        self.assertNotIn("/srv/app/canary.txt", result.to_json())

    def test_rfi_rejects_local_canary_hosts(self):
        with self.assertRaises(ScopeError):
            InclusionScanner(
                base_url="https://app.example.test/", allowed_hosts=["app.example.test"],
                mode="rfi", parameters=["url"], rfi_canary_url="https://127.0.0.1/token.txt",
                rfi_marker="UNIQUE_CANARY_MARKER_123", canary_hosts=["127.0.0.1"],
            )

    def test_rfi_requires_https_and_explicit_canary_host(self):
        with self.assertRaises(ValueError):
            InclusionScanner(
                base_url="https://app.example.test/", allowed_hosts=["app.example.test"],
                mode="rfi", parameters=["url"], rfi_canary_url="http://canary.example.test/token.txt",
                rfi_marker="UNIQUE_CANARY_MARKER_123", canary_hosts=["canary.example.test"],
            )


if __name__ == "__main__":
    unittest.main()
