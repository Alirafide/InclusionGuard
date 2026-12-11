import unittest
from unittest.mock import patch

from inclusionguard.academy import (
    TECHNIQUES,
    AcademyRunner,
    AcademyScopeError,
    _build_payload_url,
    validate_academy_url,
)


class AcademyModeTests(unittest.TestCase):
    BASE = "https://abc123.web-security-academy.net/"
    HTML = b'<html><img src="/image?filename=8.jpg"></html>'
    PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

    def test_only_https_academy_hosts_are_accepted(self):
        parsed = validate_academy_url(self.BASE)
        self.assertEqual(parsed.hostname, "abc123.web-security-academy.net")
        for bad in (
            "https://example.com/",
            "http://abc123.web-security-academy.net/",
            "https://web-security-academy.net/",
            "https://abc123.web-security-academy.net:444/",
        ):
            with self.subTest(url=bad), self.assertRaises(AcademyScopeError):
                validate_academy_url(bad)

    def test_suffix_spoof_is_rejected(self):
        with self.assertRaises(AcademyScopeError):
            validate_academy_url("https://web-security-academy.net.attacker.test/")

    def test_payload_builder_preserves_percent_encodings(self):
        samples = [
            "../../../etc/passwd",
            "/etc/passwd",
            "....//....//....//etc/passwd",
            "..%252f..%252f..%252fetc/passwd",
            "/var/www/images/../../../etc/passwd",
            "../../../etc/passwd%00.png",
        ]
        for sample in samples:
            with self.subTest(payload=sample):
                url = _build_payload_url(
                    self.BASE + "image?filename=old.jpg&keep=1",
                    "filename",
                    sample,
                )
                self.assertIn("filename=" + sample, url)
                self.assertIn("keep=1", url)
                self.assertNotIn("old.jpg", url)

    def test_six_official_lab_profiles_are_configured(self):
        self.assertEqual(len(TECHNIQUES), 6)
        self.assertEqual(
            [item.key for item in TECHNIQUES],
            [
                "simple-case",
                "absolute-path-bypass",
                "non-recursive-strip",
                "superfluous-url-decode",
                "required-path-prefix",
                "null-byte-extension-check",
            ],
        )

    def test_passwd_marker_detection(self):
        self.assertTrue(AcademyRunner._is_passwd(self.PASSWD))
        self.assertFalse(AcademyRunner._is_passwd(b"root:x:1000:1000:user:/home/user:/bin/bash\n"))
        self.assertFalse(AcademyRunner._is_passwd(b"not a passwd file\n"))

    def test_target_origin_is_pinned(self):
        runner = AcademyRunner(target=self.BASE, delay=0)
        with self.assertRaises(AcademyScopeError):
            runner._request("https://other.web-security-academy.net/image?filename=x")

    def test_explicit_endpoint_must_stay_on_lab_origin(self):
        runner = AcademyRunner(target=self.BASE, endpoint="https://attacker.test/image", delay=0)
        with self.assertRaises(AcademyScopeError):
            runner.run()

    def test_banner_detection(self):
        self.assertTrue(AcademyRunner._banner_solved(b'<div class="lab-status is-solved">Solved</div>'))
        self.assertTrue(AcademyRunner._banner_solved(b"Congratulations, you solved the lab"))
        self.assertIsNone(AcademyRunner._banner_solved(b"Welcome to the lab"))

    def _run_mock_lab_for(self, winning_technique):
        runner = AcademyRunner(target=self.BASE, delay=0)
        endpoint = self.BASE + "image?filename=8.jpg"
        expected = _build_payload_url(endpoint, "filename", winning_technique.payload)
        calls = []

        def fake_request(url):
            calls.append(url)
            runner.requests_sent += 1
            if url == self.BASE:
                return 200, "text/html", self.HTML
            if url == expected:
                return 200, "text/plain", self.PASSWD
            if url == endpoint:
                return 200, "image/jpeg", b"jpeg"
            return 404, "text/plain", b"not found"

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.passwd_disclosure_verified)
        self.assertEqual(report.successful_technique, winning_technique.key)
        self.assertEqual(report.discovered_endpoint, "/image")
        self.assertEqual(report.discovered_parameter, "filename")
        self.assertEqual(report.requests_sent, len(calls))
        self.assertEqual(len(report.results), [item.key for item in TECHNIQUES].index(winning_technique.key) + 1)
        self.assertTrue(all("Response content was not saved" in r.evidence for r in report.results if r.verified))

    def test_auto_runner_verifies_each_of_the_six_lab_profiles(self):
        for technique in TECHNIQUES:
            with self.subTest(lab=technique.key):
                self._run_mock_lab_for(technique)

    def test_direct_endpoint_query_is_supported_even_when_route_is_not_named_image(self):
        target = "https://abc123.web-security-academy.net/file?file=7.jpg"
        runner = AcademyRunner(target=target, delay=0, lab="simple-case")
        probe = _build_payload_url(target, "file", TECHNIQUES[0].payload)
        calls = []

        def fake_request(url):
            calls.append(url)
            runner.requests_sent += 1
            if url == probe:
                return 200, "text/plain", self.PASSWD
            return 200, "text/html", b'<div class="is-solved">Solved</div>'

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.passwd_disclosure_verified)
        self.assertEqual(report.discovered_endpoint, "/file")
        self.assertEqual(report.discovered_parameter, "file")
        self.assertEqual(calls[0], probe)

    def test_parameter_name_override_is_used_after_auto_discovery(self):
        runner = AcademyRunner(target=self.BASE, parameter="asset", delay=0, lab="simple-case")
        calls = []

        def fake_request(url):
            calls.append(url)
            runner.requests_sent += 1
            if url == self.BASE:
                return 200, "text/html", self.HTML
            if "asset=../../../etc/passwd" in url:
                return 200, "text/plain", self.PASSWD
            return 404, "text/plain", b"no"

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.passwd_disclosure_verified)
        self.assertEqual(report.discovered_parameter, "asset")

    def test_generic_landing_query_does_not_prevent_image_discovery(self):
        target = "https://abc123.web-security-academy.net/?lab=active"
        runner = AcademyRunner(target=target, delay=0)
        image_url = "https://abc123.web-security-academy.net/image?filename=8.jpg"
        probe = _build_payload_url(image_url, "filename", TECHNIQUES[0].payload)

        def fake_request(url):
            runner.requests_sent += 1
            if url == target:
                return 200, "text/html", self.HTML
            if url == probe:
                return 200, "text/plain", self.PASSWD
            return 200, "text/html", b"<html>Lab</html>"

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.passwd_disclosure_verified)
        self.assertEqual(report.discovered_endpoint, "/image")
        self.assertEqual(report.discovered_parameter, "filename")


if __name__ == "__main__":
    unittest.main()
