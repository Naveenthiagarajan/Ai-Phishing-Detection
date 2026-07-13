"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
Unit Testing Suite: tests/test_framework.py

This module contains unit tests to verify the correctness of preprocessing,
feature extraction, and the reusable inference pipeline in the framework.
"""

import unittest
import os
import joblib
from typing import Dict, Any

# Import module codes
from src.utils.helpers import calculate_entropy
from src.preprocessing.load_dataset import is_valid_url
from src.feature_extraction.extract_features import extract_features
from src.model.pipeline import predict_url, load_model_bundle


class TestHelpers(unittest.TestCase):
    """Verifies correctness of general helper utility functions."""

    def test_entropy_zero(self) -> None:
        """Single character string or repeating string should have 0 entropy."""
        self.assertEqual(calculate_entropy(""), 0.0)
        self.assertEqual(calculate_entropy("aaaaa"), 0.0)

    def test_entropy_known(self) -> None:
        """Verifies calculation of a known four character string (entropy should be 2.0)."""
        self.assertAlmostEqual(calculate_entropy("abcd"), 2.0, places=3)


class TestPreprocessing(unittest.TestCase):
    """Verifies that URL loading and structure validation filters correct schemes."""

    def test_valid_urls(self) -> None:
        """Verifies correct classification of standard HTTP/HTTPS URLs."""
        self.assertTrue(is_valid_url("http://google.com"))
        self.assertTrue(is_valid_url("https://paypal.com/signin?user=test"))
        self.assertTrue(is_valid_url("http://192.168.10.12/verify.html"))

    def test_invalid_urls(self) -> None:
        """Verifies detection of incomplete or non-web scheme URLs."""
        self.assertFalse(is_valid_url("google.com"))  # Missing protocol scheme
        self.assertFalse(is_valid_url("ftp://server.com"))  # Unsupported scheme
        self.assertFalse(is_valid_url(""))  # Empty
        self.assertFalse(is_valid_url(None))  # Null type check


class TestFeatureExtraction(unittest.TestCase):
    """Verifies feature extraction output shapes, names, and threat indicators."""

    def setUp(self) -> None:
        """Setup sample URLs for verification."""
        self.ip_url = "http://192.168.1.1/login.php?user=test"
        self.normal_url = "https://www.google.com"
        self.at_url = "http://www.google.com@malicious-site.com"

    def test_feature_output_keys(self) -> None:
        """Feature dictionary must contain exactly the 16 designed local features."""
        features = extract_features(self.normal_url)
        self.assertIsInstance(features, dict)
        self.assertEqual(len(features), 16)
        
        expected_keys = [
            "url_length", "domain_length", "dot_count", "hyphen_count", "slash_count",
            "digit_count", "special_char_count", "having_at", "having_https",
            "having_ip", "subdomain_count", "suspicious_keywords_count",
            "url_entropy", "path_length", "query_length", "tld"
        ]
        for key in expected_keys:
            self.assertIn(key, features)

    def test_ip_detection(self) -> None:
        """Verifies that an IP domain URL triggers the 'having_ip' indicator."""
        features = extract_features(self.ip_url)
        self.assertEqual(features["having_ip"], 1)
        self.assertEqual(features["having_https"], 0)

    def test_https_detection(self) -> None:
        """Verifies that an HTTPS URL registers correctly."""
        features = extract_features(self.normal_url)
        self.assertEqual(features["having_https"], 1)
        self.assertEqual(features["having_ip"], 0)

    def test_at_symbol_detection(self) -> None:
        """Verifies that the presence of '@' is detected."""
        features = extract_features(self.at_url)
        self.assertEqual(features["having_at"], 1)

    def test_lengths(self) -> None:
        """Verifies query and path lengths are extracted correctly."""
        features = extract_features(self.ip_url)
        self.assertEqual(features["path_length"], len("/login.php"))
        self.assertEqual(features["query_length"], len("user=test"))


class TestPipeline(unittest.TestCase):
    """Verifies that prediction pipeline executes correctly if model is present."""

    def test_prediction_output_structure(self) -> None:
        """Checks result schema structure if model bundle is present."""
        model_path = "models/phishing_model.joblib"
        if not os.path.exists(model_path):
            self.skipTest("Skipping pipeline integration test; model bundle not yet trained.")
            
        bundle = load_model_bundle(model_path)
        report = predict_url("https://github.com", bundle)
        
        self.assertIsInstance(report, dict)
        self.assertIn("url", report)
        self.assertIn("prediction", report)
        self.assertIn("confidence", report)
        self.assertIn("prob_phishing", report)
        self.assertIn("optimal_threshold", report)
        self.assertIn("model_name", report)
        self.assertIn("features", report)
        self.assertIn("shap_explanation", report)


if __name__ == "__main__":
    unittest.main()
