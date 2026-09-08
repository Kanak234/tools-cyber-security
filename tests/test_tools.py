import unittest
from unittest.mock import MagicMock, patch

from call_history import parse_call_log_output, parse_sms_output
from link_history import LinkAnalyzer
from mobi import get_imei_location
from wifi_block import parse_nmcli_output


class TestMobi(unittest.TestCase):
    def test_get_imei_location_no_endpoint(self):
        with patch.dict("os.environ", {}, clear=True):
            result = get_imei_location("123456789012345")
            self.assertIsNone(result)

    @patch("requests.get")
    def test_get_imei_location_success(self, mock_get):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "lat": 37.7749,
            "lng": -122.4194,
            "city": "San Francisco",
            "country": "USA",
        }
        mock_get.return_value = mock_response

        result = get_imei_location("123456789012345", endpoint="https://api.example-tracker.com/track")
        self.assertIsNotNone(result)
        self.assertEqual(result["latitude"], 37.7749)
        self.assertEqual(result["longitude"], -122.4194)
        self.assertEqual(result["city"], "San Francisco")
        self.assertEqual(result["country"], "USA")

    @patch("requests.get")
    def test_get_imei_location_error(self, mock_get):
        mock_get.side_effect = Exception("Connection timeout")
        result = get_imei_location("123456789012345", endpoint="https://api.example-tracker.com/track")
        self.assertIsNone(result)


class TestCallHistory(unittest.TestCase):
    def test_parse_call_log_output_valid(self):
        sample_output = (
            "Row: 0 date=1672531200000, number=+15551234567, type=1, duration=45, name=Alice\n"
            "Row: 1 date=1672534800000, number=+15559876543, type=2, duration=120, name=NULL\n"
        )
        records = parse_call_log_output(sample_output)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0][1], "+15551234567")
        self.assertEqual(records[0][2], "IN")
        self.assertEqual(records[0][3], "45")
        self.assertEqual(records[0][4], "Alice")

        self.assertEqual(records[1][1], "+15559876543")
        self.assertEqual(records[1][2], "OUT")
        self.assertEqual(records[1][4], "Unknown")

    def test_parse_call_log_output_empty(self):
        records = parse_call_log_output("")
        self.assertEqual(records, [])

    def test_parse_sms_output_valid(self):
        sample_output = (
            "Row: 0 date=1672531200000, address=+15550001111, body=Hello security team!\n"
            "Row: 1 date=1672534800000, address=+15550002222, body=Alert: verification code 4521\n"
        )
        records = parse_sms_output(sample_output)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0][1], "+15550001111")
        self.assertEqual(records[0][2], "Hello security team!")
        self.assertEqual(records[1][1], "+15550002222")
        self.assertEqual(records[1][2], "Alert: verification code 4521")


class TestWifiBlock(unittest.TestCase):
    def test_parse_nmcli_output(self):
        sample_output = (
            "Office_Secure:85:WPA2:AA:BB:CC:DD:EE:FF\n"
            "Guest_WiFi:60:WPA2:11:22:33:44:55:66\n"
            "Office_Secure:45:WPA2:AA:BB:CC:DD:EE:00\n"
        )
        networks = parse_nmcli_output(sample_output)
        self.assertEqual(len(networks), 2)
        self.assertIn("Office_Secure (85%)", networks)
        self.assertIn("Guest_WiFi (60%)", networks)

    def test_parse_nmcli_output_empty(self):
        networks = parse_nmcli_output("")
        self.assertEqual(networks, [])


class TestLinkHistory(unittest.TestCase):
    def test_link_analyzer_heuristics(self):
        analyzer = LinkAnalyzer("http://192.168.1.1/a/very/long/path/that/exceeds/seventy-five/characters/for/testing/heuristics/flags")
        analyzer.host = "192.168.1.1"
        analyzer.domain = "192.168.1.1"
        flags = analyzer._analyze_heuristics()
        self.assertTrue(any("IP address" in f for f in flags))
        self.assertTrue(any("unusually long" in f for f in flags))

    def test_link_analyzer_parse_html(self):
        html_doc = """
        <html>
            <head><title>Test Security Portal</title><meta name="description" content="Portal test"></head>
            <body>
                <a href="/login">Login</a>
                <script src="/app.js"></script>
            </body>
        </html>
        """
        analyzer = LinkAnalyzer("https://example.com")
        metadata = analyzer._parse_html(html_doc)
        self.assertEqual(metadata.get("title"), "Test Security Portal")
        self.assertEqual(metadata.get("links_count"), 1)
        self.assertEqual(metadata.get("scripts_count"), 1)

    def test_calculate_risk(self):
        analyzer = LinkAnalyzer("http://example.com")
        analyzer.report = {
            "http": {
                "is_secure": False,
                "security_headers": {
                    "Strict-Transport-Security": "MISSING",
                    "Content-Security-Policy": "MISSING",
                    "X-Frame-Options": "MISSING",
                    "X-Content-Type-Options": "MISSING",
                },
                "redirects": ["r1", "r2", "r3"],
            },
            "ssl": {"error": "No SSL"},
            "heuristics": ["Suspicious flag"],
        }
        risk = analyzer._calculate_risk()
        self.assertEqual(risk["level"], "HIGH")
        self.assertGreaterEqual(risk["score"], 60)


if __name__ == "__main__":
    unittest.main()
