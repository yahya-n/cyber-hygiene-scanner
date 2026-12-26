import io
import unittest
from unittest.mock import patch

from app import create_app
from app.report import pdf_report
from app.scanner import ScanError, inspect_headers, normalize_origin, public_address, scan, score


class ScannerTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_origin("https://EXAMPLE.com:443/"), "https://example.com")

    def test_invalid_origins(self):
        for value in ["file:///etc/passwd", "http://127.0.0.1", "http://localhost", "https://a.example/path",
                      "https://user:pass@example.com", "https://example.com:8080", "https://example.com?x=1",
                      "https://example.com#fragment", "https://example.com\\@evil.example", "https://example.com\n"]:
            with self.subTest(value=value), self.assertRaises(ScanError):
                normalize_origin(value)

    @patch("app.scanner.socket.getaddrinfo")
    def test_non_public_dns_denied(self, lookup):
        for ip in ["127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "224.0.0.1", "::ffff:8.8.8.8"]:
            lookup.return_value = [(0, 0, 0, "", (ip, 443))]
            with self.subTest(ip=ip), self.assertRaises(ScanError):
                public_address("example.com", 443)

    @patch("app.scanner.socket.getaddrinfo")
    def test_mixed_dns_denied(self, lookup):
        lookup.return_value = [(0, 0, 0, "", ("8.8.8.8", 443)), (0, 0, 0, "", ("127.0.0.1", 443))]
        with self.assertRaises(ScanError):
            public_address("example.com", 443)

    @patch("app.scanner.socket.getaddrinfo")
    def test_scope_before_network(self, lookup):
        with self.assertRaises(ScanError):
            scan("https://example.com", {"https://allowed.example"})
        lookup.assert_not_called()

    def test_header_scoring(self):
        findings = inspect_headers("https://example.com", [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()")])
        self.assertEqual(score(findings), 100)
        weak = inspect_headers("https://example.com", [("Strict-Transport-Security", "max-age=0")])
        self.assertEqual(next(f["status"] for f in weak if f["check"] == "Strict-Transport-Security"), "review")
        self.assertLess(score(weak), 100)

    def clickjacking_status(self, *headers):
        findings = inspect_headers("https://demo.example", list(headers))
        return next(f["status"] for f in findings if f["check"] == "Clickjacking protection")

    def test_unrestricted_frame_ancestors_need_review(self):
        for sources in ["*", "https:", "http:", "HTTPS:", "https://*", "*:443", "*:*", "'self' *"]:
            with self.subTest(sources=sources):
                policy = ("Content-Security-Policy", f"default-src 'self'; frame-ancestors {sources}")
                self.assertEqual(self.clickjacking_status(policy), "review")

    def test_restricted_frame_ancestors_pass(self):
        # An empty source list matches nothing, so it is equivalent to 'none'.
        for sources in ["", "'none'", "'self'", "https://partner.example", "https://*.partner.example"]:
            with self.subTest(sources=sources):
                policy = ("Content-Security-Policy", f"default-src 'self'; frame-ancestors {sources}")
                self.assertEqual(self.clickjacking_status(policy), "pass")

    def test_frame_ancestors_overrides_x_frame_options(self):
        deny = ("X-Frame-Options", "DENY")
        self.assertEqual(self.clickjacking_status(deny, ("Content-Security-Policy", "frame-ancestors *")), "review")
        self.assertEqual(self.clickjacking_status(deny, ("Content-Security-Policy", "default-src 'self'")), "pass")

    def test_only_ascii_whitespace_separates_directive_tokens(self):
        # Browsers read a non-breaking space as part of an unknown directive name.
        name = "Content-Security-Policy"
        self.assertEqual(self.clickjacking_status((name, "frame-ancestors\u00a0'none'")), "review")
        self.assertEqual(self.clickjacking_status((name, "\u00a0frame-ancestors 'none'")), "review")
        self.assertEqual(self.clickjacking_status(
            (name, "frame-ancestors\u00a0*"), ("X-Frame-Options", "DENY")), "pass")
        self.assertEqual(self.clickjacking_status((name, "\tframe-ancestors\t'none' ")), "pass")

    def test_every_policy_and_first_directive_apply(self):
        name = "Content-Security-Policy"
        self.assertEqual(self.clickjacking_status((name, "frame-ancestors *"), (name, "frame-ancestors 'none'")), "pass")
        self.assertEqual(self.clickjacking_status((name, "frame-ancestors *, frame-ancestors 'none'")), "pass")
        self.assertEqual(self.clickjacking_status((name, "frame-ancestors *; frame-ancestors 'none'")), "review")

    @patch("app.scanner.ssl.create_default_context")
    @patch("app.scanner.http.client.HTTPSConnection")
    @patch("app.scanner.socket.create_connection")
    @patch("app.scanner.public_address", return_value="8.8.8.8")
    def test_pinned_request_no_redirect(self, resolve, connect, http, tls):
        response = http.return_value.getresponse.return_value
        response.status = 302
        response.getheaders.return_value = [("Location", "https://other.example")]
        result = scan("https://example.com", {"https://example.com"})
        connect.assert_called_once_with(("8.8.8.8", 443), timeout=8)
        tls.return_value.wrap_socket.assert_called_once_with(connect.return_value, server_hostname="example.com")
        self.assertEqual(http.return_value.request.call_args.args[:2], ("HEAD", "/"))
        self.assertEqual(http.return_value.request.call_count, 1)
        self.assertEqual(result["http_status"], 302)

    def test_pdf(self):
        result = {"origin":"https://example.com", "http_status":200, "score":10,
                  "findings":inspect_headers("https://example.com", []), "limitations":"Sample report"}
        self.assertTrue(pdf_report(result).startswith(b"%PDF"))


class WebTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True, "ALLOWED_ORIGINS": "https://example.com", "SECRET_KEY": "testing-only"})
        self.client = self.app.test_client()
        self.client.get("/")
        with self.client.session_transaction() as session:
            self.token = session["token"]

    def test_csrf(self):
        self.assertEqual(self.client.post("/scan", data={"target":"https://example.com", "authorized":"yes"}).status_code, 403)

    def test_permission_required(self):
        self.assertEqual(self.client.post("/scan", data={"target":"https://example.com", "token":self.token}).status_code, 400)

    @patch("app.routes.scan")
    def test_report_is_session_bound(self, mock_scan):
        mock_scan.return_value = {"origin":"https://example.com","http_status":200,"score":25,
                                  "findings":inspect_headers("https://example.com", []),"limitations":"Test"}
        result = self.client.post("/scan", data={"target":"https://example.com","token":self.token,"authorized":"yes"})
        self.assertEqual(result.status_code, 200)
        import re
        url = re.search(rb'href="(/download/[^"]+)"', result.data).group(1).decode()
        self.assertEqual(self.client.get(url).mimetype, "application/pdf")
        self.assertEqual(self.app.test_client().get(url).status_code, 404)
        self.assertEqual(self.client.get("/static/reports/example.pdf").status_code, 404)

    def test_empty_allowlist_promotes_offline_demo(self):
        app = create_app({"TESTING": True, "ALLOWED_ORIGINS": ""})
        client = app.test_client()
        response = client.get("/")
        self.assertEqual(response.status_code, 200)
        with client.session_transaction() as session:
            token = session["token"]
        demo_response = client.post("/demo", data={"token": token})
        self.assertEqual(demo_response.status_code, 200)
        self.assertIn(b">68<", demo_response.data)
        demo_position = response.data.index(b"Offline demo")
        assessment_position = response.data.index(b"New assessment")
        self.assertLess(demo_position, assessment_position)
        self.assertIn(b"synthetic example data", response.data)
        self.assertIn(b"makes no network requests", response.data)
        self.assertIn(b'name="target" required disabled', response.data)
        self.assertIn(b"Run assessment</button>", response.data)
        self.assertIn(b"disabled", response.data)

    def test_empty_allowlist_keeps_demo_unavailable_to_viewers(self):
        from werkzeug.security import generate_password_hash

        app = create_app({
            "TESTING": True,
            "ALLOWED_ORIGINS": "",
            "USERS": {
                "viewer": {
                    "role": "viewer",
                    "hash": generate_password_hash("test", method="scrypt:1024:8:1"),
                }
            },
        })
        client = app.test_client()
        response = client.get("/", auth=("viewer", "test"))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"Offline demo", response.data)
        self.assertEqual(
            client.post("/demo", data={"token": "irrelevant"}, auth=("viewer", "test")).status_code,
            403,
        )

    def test_response_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")

    def test_legacy_upload_removed(self):
        self.assertEqual(self.client.post("/scan-file", data={"file":(io.BytesIO(b"test"),"test.txt")}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
