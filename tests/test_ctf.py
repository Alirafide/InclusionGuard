import base64
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from inclusionguard.ctf import (
    CTFLabRunner,
    CTFScopeError,
    PARAM_CANDIDATES,
    _payload_url,
    _validate_flag_path,
)


class CTFModeTests(unittest.TestCase):
    TARGET = "http://127.0.0.1:8080/"
    HOST = "127.0.0.1"
    HTML = (
        b'<html><img src="/download?filename=7.png">'
        b'<form action="/fetch" method="get"><input name="page"></form></html>'
    )
    PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

    def make_runner(self, **kwargs):
        defaults = dict(
            target=self.TARGET,
            allowed_hosts=[self.HOST],
            allow_private_target=True,
            delay=0.25,
            max_requests=80,
        )
        defaults.update(kwargs)
        return CTFLabRunner(**defaults)

    def test_exact_host_allowlist_is_required(self):
        with self.assertRaises(CTFScopeError):
            CTFLabRunner(
                target=self.TARGET,
                allowed_hosts=["localhost"],
                allow_private_target=True,
            )

    def test_remote_http_requires_explicit_local_lab_opt_in(self):
        with self.assertRaises(CTFScopeError):
            CTFLabRunner(
                target="http://ctf.example.test/",
                allowed_hosts=["ctf.example.test"],
            )

    def test_private_target_requires_opt_in(self):
        with self.assertRaises(CTFScopeError):
            CTFLabRunner(
                target="https://127.0.0.1/",
                allowed_hosts=["127.0.0.1"],
            )

    def test_scope_is_pinned_to_exact_origin(self):
        runner = self.make_runner()
        with self.assertRaises(CTFScopeError):
            runner._assert_scope("http://127.0.0.1:8081/other")
        self.assertIsNone(runner._resolve("https://other.example/", self.TARGET))

    def test_only_flag_like_custom_paths_are_allowed(self):
        self.assertEqual(_validate_flag_path("/var/www/html/flag.txt"), "/var/www/html/flag.txt")
        for path in ("/etc/shadow", "relative/flag.txt", "/tmp/../flag.txt", "/var/www/passwd"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                _validate_flag_path(path)

    def test_payload_builder_preserves_percent_encodings_and_query_pairs(self):
        out = _payload_url("http://127.0.0.1:8080/view?keep=1&file=old", "file", "..%252f..%252fetc/passwd")
        self.assertIn("keep=1", out)
        self.assertIn("file=..%252f..%252fetc/passwd", out)
        self.assertNotIn("old", out)

    def test_discovery_finds_image_parameter_and_get_form_fields(self):
        runner = self.make_runner()
        runner._request = lambda url: (200, "text/html", self.HTML)
        routes, params = runner._discover()
        self.assertIn("http://127.0.0.1:8080/download?filename=7.png", routes)
        self.assertIn("http://127.0.0.1:8080/fetch", routes)
        self.assertIn("filename", params)
        self.assertIn("page", params)

    def test_default_parameter_inventory_is_nonempty(self):
        self.assertIn("filename", PARAM_CANDIDATES)
        self.assertIn("include", PARAM_CANDIDATES)

    def test_php_filter_base64_proof_detection(self):
        from inclusionguard.ctf import CTFLabRunner
        encoded = base64.b64encode(self.PASSWD)
        platform, proof = CTFLabRunner._proof(b"<pre>" + encoded + b"</pre>")
        self.assertEqual(platform, "linux")
        self.assertIn("Base64-encoded", proof)

    def test_runner_confirms_lfi_and_extracts_ctf_flag_without_dumping_file(self):
        runner = self.make_runner(parameters=["filename"], endpoints=["/download?filename=7.png"])
        calls = []

        def fake_request(url):
            calls.append(url)
            runner.requests_sent += 1
            if url == self.TARGET:
                return 200, "text/html", self.HTML
            if "filename=../../../etc/passwd" in url:
                return 200, "text/plain", self.PASSWD + b"flag{unit_test_success}\n"
            return 404, "text/plain", b"not found"

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.file_read_verified)
        self.assertEqual(report.platform_detected, "linux")
        self.assertEqual(report.flag_found, "flag{unit_test_success}")
        self.assertEqual(report.requests_sent, len(calls))
        self.assertNotIn("daemon:x", report.to_json())
        self.assertTrue(any(item.technique == "relative-3" for item in report.probes))

    def test_user_flag_path_only_runs_after_file_read_proof(self):
        runner = self.make_runner(
            parameters=["filename"],
            endpoints=["/download?filename=7.png"],
            flag_paths=["/var/www/html/flag.txt"],
        )
        seen = []

        def fake_request(url):
            seen.append(url)
            runner.requests_sent += 1
            if url == self.TARGET:
                return 200, "text/html", self.HTML
            if "filename=../../../etc/passwd" in url:
                return 200, "text/plain", self.PASSWD
            if "flag.txt" in url:
                return 200, "text/plain", b"flag{custom_path_success}"
            return 404, "text/plain", b"not found"

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.file_read_verified)
        self.assertEqual(report.flag_found, "flag{custom_path_success}")
        self.assertTrue(any("flag.txt" in value for value in seen))

    def test_rfi_requires_https_canary_and_exact_canary_allowlist(self):
        with self.assertRaises(CTFScopeError):
            self.make_runner(
                rfi_canary_url="https://canary.example.test/marker.txt",
                rfi_marker="UNIQUE_MARKER_123",
                allowed_canary_hosts=[],
            )

    def test_rfi_static_canary_marker_is_detected(self):
        runner = self.make_runner(
            parameters=["url"],
            endpoints=["/include?url=home"],
            rfi_canary_url="https://canary.example.test/marker.txt",
            rfi_marker="UNIQUE_MARKER_123",
            allowed_canary_hosts=["canary.example.test"],
        )

        def fake_request(url):
            runner.requests_sent += 1
            if url == self.TARGET:
                return 200, "text/html", self.HTML
            if "url=https://canary.example.test/marker.txt" in urllib.parse.unquote(url):
                return 200, "text/plain", b"UNIQUE_MARKER_123"
            return 404, "text/plain", b"no"

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertTrue(report.rfi_canary_verified)

    def test_real_local_http_ctf_smoke_test(self):
        fake_passwd = self.PASSWD
        fake_flag = b"flag{local_http_integration_success}"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path == "/":
                    body = b'<html><img src="/download?filename=sample.jpg"></html>'
                    status = 200
                elif parsed.path == "/download":
                    value = parse_qs(parsed.query).get("filename", [""])[0]
                    if value == "../../../etc/passwd":
                        body, status = fake_passwd, 200
                    elif "flag.txt" in value:
                        body, status = fake_flag, 200
                    else:
                        body, status = b"not found", 404
                else:
                    body, status = b"not found", 404
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):  # noqa: A003
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            target = f"http://127.0.0.1:{port}/"
            runner = CTFLabRunner(
                target=target,
                allowed_hosts=["127.0.0.1"],
                endpoints=["/download?filename=sample.jpg"],
                parameters=["filename"],
                flag_paths=["/var/www/html/flag.txt"],
                allow_private_target=True,
                delay=0.25,
                max_requests=20,
            )
            report = runner.run()
            self.assertTrue(report.file_read_verified)
            self.assertEqual(report.flag_found, "flag{local_http_integration_success}")
            self.assertGreaterEqual(report.requests_sent, 3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_request_budget_is_hard_capped(self):
        runner = self.make_runner(max_requests=1, parameters=["filename"], endpoints=["/download"])
        calls = []

        def fake_request(url):
            calls.append(url)
            runner.requests_sent += 1
            return 200, "text/html", self.HTML

        with patch.object(runner, "_request", side_effect=fake_request):
            report = runner.run()
        self.assertEqual(report.requests_sent, 1)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
