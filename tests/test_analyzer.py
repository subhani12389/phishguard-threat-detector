"""
Unit and API integration tests for PhishGuard.
Run with: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import analyze_url  # noqa: E402
from app import create_app  # noqa: E402


class TestAnalyzer(unittest.TestCase):
    def test_legitimate_urls_are_safe(self):
        safe_urls = [
            "https://github.com/login",
            "https://www.google.com/search?q=cybersecurity",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://www.paypal.com/signin",
            "https://login.microsoftonline.com/common/oauth2",
        ]
        for url in safe_urls:
            with self.subTest(url=url):
                report = analyze_url(url)
                self.assertEqual(report["risk_level"], "Safe", f"Unexpectedly flagged {url}: {report['findings']}")
                self.assertLess(report["risk_score"], 20)
                self.assertTrue(report["is_https"])

    def test_brand_subdomain_spoof_is_critical(self):
        report = analyze_url("http://paypal.com.verify-account.xyz/signin")
        self.assertEqual(report["risk_level"], "Critical Threat")
        self.assertGreaterEqual(report["risk_score"], 70)
        self.assertEqual(report["registered_domain"], "verify-account.xyz")
        ids = {f["id"] for f in report["findings"]}
        self.assertIn("brand_subdomain", ids)

    def test_typosquat_leetspeak_detected(self):
        report = analyze_url("https://paypa1-security-update.top/confirm")
        self.assertGreaterEqual(report["risk_score"], 45)
        ids = {f["id"] for f in report["findings"]}
        self.assertTrue("brand_typosquat" in ids or "brand_in_domain" in ids)

    def test_ip_host_and_non_standard_port(self):
        report = analyze_url("http://192.168.1.45:8080/banking/login")
        self.assertEqual(report["risk_level"], "Critical Threat")
        ids = {f["id"] for f in report["findings"]}
        self.assertIn("ip_host", ids)
        self.assertIn("non_standard_port", ids)

    def test_embedded_at_symbol_hiding_host(self):
        report = analyze_url("https://www.google.com@evil-login.tk/reset")
        self.assertEqual(report["risk_level"], "Critical Threat")
        ids = {f["id"] for f in report["findings"]}
        self.assertIn("at_symbol_authority", ids)

    def test_double_extension_malware_lure(self):
        report = analyze_url("https://cdn-docs.click/invoice_2026.pdf.exe")
        self.assertGreaterEqual(report["risk_score"], 70)
        ids = {f["id"] for f in report["findings"]}
        self.assertIn("double_extension", ids)

    def test_url_shortener_flagged(self):
        report = analyze_url("https://bit.ly/3xClaimBonus")
        self.assertGreaterEqual(report["risk_score"], 20)
        ids = {f["id"] for f in report["findings"]}
        self.assertIn("url_shortener", ids)

    def test_open_redirect_on_trusted_domain_still_flagged(self):
        report = analyze_url("https://www.google.com/url?redirect=http://evil-phish.xyz/login")
        ids = {f["id"] for f in report["findings"]}
        self.assertIn("open_redirect", ids)
        self.assertGreaterEqual(report["risk_score"], 20)

    def test_dangerous_javascript_scheme_blocked_and_scored(self):
        report = analyze_url("javascript:alert(document.cookie)")
        self.assertEqual(report["risk_level"], "Critical Threat")
        self.assertGreaterEqual(report["risk_score"], 80)

    def test_punycode_and_mixed_script_homograph(self):
        puny = analyze_url("https://xn--pple-43d.com/login")
        self.assertIn("punycode_homograph", {f["id"] for f in puny["findings"]})

        # Cyrillic 'а' inside "apple"
        mixed = analyze_url("https://\u0430pple.com/verify")
        self.assertIn("mixed_script_homograph", {f["id"] for f in mixed["findings"]})

    def test_decimal_obfuscated_ip_detected(self):
        report = analyze_url("http://3232235777/login")
        self.assertIn("ip_host", {f["id"] for f in report["findings"]})

    def test_invalid_inputs_raise_value_error(self):
        for bad in ["", "   ", "not a url", "x" * 2100]:
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    analyze_url(bad)

    def test_bare_domain_normalized_gracefully(self):
        report = analyze_url("example.com")
        self.assertEqual(report["normalized_url"], "http://example.com")
        self.assertIn("missing_scheme", {f["id"] for f in report["findings"]})


class TestFlaskAPI(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "test.db"
        os.environ["PHISHGUARD_DB"] = str(self.db_path)
        self.app = create_app(seed_samples=False)
        self.app.testing = True
        self.client = self.app.test_client()

    def tearDown(self):
        os.environ.pop("PHISHGUARD_DB", None)
        self._tmp.cleanup()

    def test_health_and_security_headers(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "ok")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", resp.headers)

    def test_dashboard_renders(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"PhishGuard", resp.data)

    def test_scan_persist_filter_export_and_delete(self):
        # 1. Scan a phishing URL
        r1 = self.client.post("/api/scan", json={"url": "http://paypal.com.verify-account.xyz/signin"})
        self.assertEqual(r1.status_code, 201)
        phish = r1.get_json()
        self.assertEqual(phish["risk_level"], "Critical Threat")

        # 2. Scan a safe URL
        r2 = self.client.post("/api/scan", json={"url": "https://github.com/login"})
        self.assertEqual(r2.status_code, 201)
        safe = r2.get_json()
        self.assertEqual(safe["risk_level"], "Safe")

        # 3. Bulk scan
        r_bulk = self.client.post("/api/scan/bulk", json={"urls": ["https://bit.ly/abc", "https://example.org"]})
        self.assertEqual(r_bulk.status_code, 201)
        self.assertEqual(r_bulk.get_json()["scanned"], 2)

        # 4. List & filter history
        hist_all = self.client.get("/api/history").get_json()
        self.assertEqual(hist_all["total"], 4)

        hist_crit = self.client.get("/api/history?level=Critical+Threat").get_json()
        self.assertEqual(hist_crit["total"], 1)

        hist_q = self.client.get("/api/history?q=paypal").get_json()
        self.assertEqual(hist_q["total"], 1)

        # 5. Detail fetch
        detail = self.client.get(f"/api/history/{phish['id']}").get_json()
        self.assertEqual(detail["id"], phish["id"])
        self.assertTrue(len(detail["findings"]) > 0)
        self.assertTrue(len(detail["anatomy"]) > 0)

        # 6. Stats
        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["total_scans"], 4)
        self.assertEqual(stats["critical_count"], 1)
        self.assertEqual(stats["safe_count"], 2)

        # 7. CSV export
        csv_resp = self.client.get("/api/export/csv")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("text/csv", csv_resp.content_type)
        self.assertIn(b"verify-account.xyz", csv_resp.data)

        # 8. Delete one & clear all
        del_resp = self.client.delete(f"/api/history/{safe['id']}")
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(self.client.get(f"/api/history/{safe['id']}").status_code, 404)

        clear_resp = self.client.delete("/api/history")
        self.assertEqual(clear_resp.status_code, 200)
        self.assertEqual(clear_resp.get_json()["removed_count"], 3)
        self.assertEqual(self.client.get("/api/history").get_json()["total"], 0)

    def test_csv_formula_injection_neutralized(self):
        self.client.post("/api/scan", json={"url": "http://example.com/?q=1"})
        from database import _safe_csv_cell
        self.assertEqual(_safe_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(_safe_csv_cell("@SUM(1+1)"), "'@SUM(1+1)")

    def test_invalid_scan_returns_400(self):
        resp = self.client.post("/api/scan", json={"url": ""})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.get_json())


if __name__ == "__main__":
    unittest.main()
