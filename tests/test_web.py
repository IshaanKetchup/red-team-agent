import unittest

from scanner.web import (
    PageParser,
    _base_url,
    _is_web_service,
)
from engine.rules import detect_web_security_headers


class TestWebDiscovery(unittest.TestCase):

    def test_detects_common_web_ports(self):
        service = {
            "host_ip": "192.168.56.20",
            "port": 8080,
            "protocol": "tcp",
            "service": "http",
        }

        self.assertTrue(_is_web_service(service))

    def test_ignores_udp(self):
        service = {
            "host_ip": "192.168.56.20",
            "port": 80,
            "protocol": "udp",
            "service": "http",
        }

        self.assertFalse(_is_web_service(service))

    def test_https_url_for_tls_port(self):
        self.assertEqual(
            _base_url(
                "192.168.56.20",
                443,
                {"service": "https"},
            ),
            "https://192.168.56.20/",
        )

    def test_http_url_for_alternate_port(self):
        self.assertEqual(
            _base_url(
                "192.168.56.20",
                8080,
                {"service": "http"},
            ),
            "http://192.168.56.20:8080/",
        )

    def test_extracts_title_forms_and_links(self):
        parser = PageParser()
        parser.feed("""
            <html>
              <title> Test Site </title>
              <form action="/login" method="post">
                <input name="username" type="text">
              </form>
              <a href="/about">About</a>
            </html>
        """)

        self.assertEqual(parser.title, "Test Site")
        self.assertEqual(len(parser.forms), 1)
        self.assertEqual(
            parser.forms[0]["method"],
            "post",
        )
        self.assertEqual(parser.links, ["/about"])

    def test_reports_missing_security_headers(self):
        observations = [{
            "host_ip": "192.168.56.20",
            "port": 80,
            "url": "http://192.168.56.20/",
            "final_url": "http://192.168.56.20/",
            "status_code": 200,
            "headers": {},
            "error": "",
        }]

        findings = detect_web_security_headers(observations)

        self.assertTrue(findings)
        self.assertTrue(
            all(
                finding["rule"] == "WEB_SECURITY_HEADER_MISSING"
                for finding in findings
            )
        )
        self.assertTrue(
            all(
                finding["host"] == "192.168.56.20"
                for finding in findings
            )
        )

    def test_missing_hsts_only_reported_for_https(self):
        http_observation = {
            "host_ip": "192.168.56.20",
            "port": 80,
            "url": "http://192.168.56.20/",
            "final_url": "http://192.168.56.20/",
            "status_code": 200,
            "headers": {},
            "error": "",
        }

        findings = detect_web_security_headers(
            [http_observation]
        )

        self.assertFalse(
            any(
                "Strict-Transport-Security" in finding["evidence"]
                for finding in findings
            )
        )

    def test_failed_probe_does_not_create_header_findings(self):
        observations = [{
            "host_ip": "192.168.56.20",
            "port": 8080,
            "url": "http://192.168.56.20:8080/",
            "final_url": "",
            "status_code": None,
            "headers": {},
            "error": "Connection refused",
        }]

        self.assertEqual(
            detect_web_security_headers(observations),
            [],
        )


if __name__ == "__main__":
    unittest.main()
