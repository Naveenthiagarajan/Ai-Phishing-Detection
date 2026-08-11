import unittest
from fastapi.testclient import TestClient
from app import app
from typing import Dict, Any, List

class TestFastAPIGatewayEndpoints(unittest.TestCase):
    """
    Verifies that the FastAPI Security Gateway endpoints resolve, validate parameter structures,
    correctly route scans, and report correct statistics.
    """

    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_health_check(self) -> None:
        """
        Verifies GET /health endpoint returns health details, active models list, and API version.
        """
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("status", data)
        self.assertIn("loaded_models", data)
        self.assertIn("model_names", data)
        self.assertIn("training_date", data)
        self.assertIn("cache_status", data)
        self.assertIn("database_status", data)
        self.assertEqual(data["api_version"], "2.0.0")

    def test_scan_url_success(self) -> None:
        """
        Verifies POST /scan/url processes normal URLs, returns correct schema fields and processing time.
        """
        payload = {"url": "https://google.com"}
        response = self.client.post("/scan/url", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        # Verify schema keys
        self.assertEqual(data["url"], "https://google.com")
        self.assertIn("prediction", data)
        self.assertIn("raw_class", data)
        self.assertIn("confidence", data)
        self.assertIn("prob_phishing", data)
        self.assertIn("optimal_threshold", data)
        self.assertIn("model_name", data)
        self.assertIn("features", data)
        self.assertIn("shap_explanation", data)
        self.assertIn("source", data)
        self.assertIn("prediction_source", data)
        self.assertIn("risk_score", data)
        self.assertIn("threat_indicators", data)
        self.assertIn("processing_time_ms", data)
        
        self.assertIsInstance(data["processing_time_ms"], float)
        self.assertIsInstance(data["threat_indicators"], list)

    def test_scan_url_validation_error(self) -> None:
        """
        Verifies invalid or malformed URL structures return HTTP 422.
        """
        # Empty url
        response = self.client.post("/scan/url", json={"url": ""})
        self.assertEqual(response.status_code, 422)

        # Invalid scheme
        response = self.client.post("/scan/url", json={"url": "ftp://google.com"})
        self.assertEqual(response.status_code, 422)

    def test_scan_email_success(self) -> None:
        """
        Verifies POST /scan/email parses email body, cleans content, classifies,
        extracts embedded links, scans them, and returns a unified combined report.
        """
        payload = {
            "email": "Urgent: Please update your bank details at https://secure-bank-login.com immediately!"
        }
        response = self.client.post("/scan/email", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertIn("prediction", data)
        self.assertIn("confidence", data)
        self.assertIn("risk_level", data)
        self.assertIn("threat_keywords", data)
        self.assertIn("extracted_urls", data)
        self.assertIn("url_predictions", data)
        self.assertIn("combined_score", data)
        self.assertIn("explanation", data)
        self.assertIn("processing_time_ms", data)
        
        self.assertIn("https://secure-bank-login.com", data["extracted_urls"])
        self.assertIsInstance(data["url_predictions"], list)

    def test_scan_email_validation_error(self) -> None:
        """
        Verifies empty email bodies return HTTP 422.
        """
        response = self.client.post("/scan/email", json={"email": ""})
        self.assertEqual(response.status_code, 422)

    def test_scan_combined_both(self) -> None:
        """
        Verifies POST /scan/combined accepts both a URL and an email, runs joint scanning, and combines risks.
        """
        payload = {
            "url": "https://google.com",
            "email": "Meeting starts at 3 PM. Join at https://zoom.us"
        }
        response = self.client.post("/scan/combined", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertIn("overall_risk_score", data)
        self.assertIn("threat_level", data)
        self.assertIn("final_decision", data)
        self.assertIn("reasoning", data)
        self.assertIn("processing_time_ms", data)

    def test_scan_combined_validation_error(self) -> None:
        """
        Verifies combined scans with empty parameters return HTTP 422.
        """
        response = self.client.post("/scan/combined", json={})
        self.assertEqual(response.status_code, 422)

    def test_metrics_summary(self) -> None:
        """
        Verifies GET /metrics/summary tracks gateway statistics and reports them.
        """
        # Run a scan to ensure metrics are updated
        self.client.post("/scan/url", json={"url": "https://wikipedia.org"})
        
        response = self.client.get("/metrics/summary")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertIn("total_requests", data)
        self.assertIn("url_scans", data)
        self.assertIn("email_scans", data)
        self.assertIn("cache_hits", data)
        self.assertIn("cache_misses", data)
        self.assertIn("cache_hit_ratio", data)
        self.assertIn("reputation_hits", data)
        self.assertIn("ml_predictions", data)
        self.assertIn("average_latency_ms", data)
        self.assertIn("phishing_detected", data)
        self.assertIn("legitimate_detected", data)
        
        self.assertGreater(data["total_requests"], 0)

if __name__ == "__main__":
    unittest.main()
