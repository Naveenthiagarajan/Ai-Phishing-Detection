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

# Import email_nlp modules
from src.email_nlp.email_parser import strip_html_tags, extract_urls_from_text, parse_raw_email
from src.email_nlp.text_preprocessing import preprocess_email_text, clean_text
from src.email_nlp.feature_engineering import EmailTextVectorizer
from src.email_nlp.nlp_classifier import predict_email_text, load_nlp_model_bundle
from src.email_nlp.risk_combiner import combine_email_and_url_risks

# Import threat_intel modules
from src.threat_intel.local_db import (
    initialize_database,
    seed_legitimate_domains,
    lookup_domain,
    lookup_cached_prediction,
    save_prediction,
    cleanup_expired_cache,
    get_connection
)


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


class TestEmailParser(unittest.TestCase):
    """Verifies correctness of HTML stripping and URL extraction from email bodies."""

    def test_strip_html(self) -> None:
        raw_html = "<html><body><p>Hello <b>World</b>!</p><style>p {color:red;}</style></body></html>"
        cleaned = strip_html_tags(raw_html)
        self.assertEqual(cleaned, "Hello World !")

    def test_url_extraction(self) -> None:
        body = "Please visit http://paypal.com/signin and also https://google.com for info."
        urls = extract_urls_from_text(body)
        self.assertIn("http://paypal.com/signin", urls)
        self.assertIn("https://google.com", urls)
        self.assertEqual(len(urls), 2)


class TestEmailPreprocessing(unittest.TestCase):
    """Verifies that text preprocessing cleans, tokenizes, and filters stopwords correctly."""

    def test_preprocessing(self) -> None:
        raw_text = "URGENT: Please verify your account information immediately!"
        # Clean text should lowercase and strip punctuation
        cleaned = clean_text(raw_text)
        self.assertEqual(cleaned, "urgent please verify your account information immediately")
        
        # Preprocessing should remove stopwords like "please", "your"
        preprocessed = preprocess_email_text(raw_text)
        self.assertIn("urgent", preprocessed)
        self.assertIn("verify", preprocessed)
        self.assertNotIn("please", preprocessed)
        self.assertNotIn("your", preprocessed)


class TestEmailFeatureEngineering(unittest.TestCase):
    """Verifies that the vectorizer wrapper fits and transforms correctly."""

    def test_vectorizer(self) -> None:
        texts = ["urgent account verify", "weekly meeting agenda report"]
        vectorizer = EmailTextVectorizer(max_features=10)
        X = vectorizer.fit_transform(texts)
        self.assertEqual(X.shape[0], 2)  # 2 samples
        self.assertGreater(X.shape[1], 0)  # non-zero feature columns
        
        feature_names = vectorizer.get_feature_names()
        self.assertIn("verify", feature_names)


class TestEmailNLPClassifier(unittest.TestCase):
    """Verifies prediction and risk score combination pipelines."""

    def test_risk_combiner(self) -> None:
        # High text threat, no URLs
        text_result = {
            "prediction": "Phishing",
            "confidence": 0.85,
            "threat_score": 0.85,
            "threat_keywords": ["urgent", "verify"]
        }
        combined = combine_email_and_url_risks(text_result, [], weight_text=0.4, weight_url=0.6)
        self.assertEqual(combined["prediction"], "Phishing")
        self.assertEqual(combined["threat_score"], 0.85)
        self.assertEqual(combined["email_risk_level"], "High")

        # Low text threat, but extremely high URL threat
        text_result_low = {
            "prediction": "Legitimate",
            "confidence": 0.95,
            "threat_score": 0.05,
            "threat_keywords": []
        }
        url_reports = [
            {"url": "http://paypal-spoof.com", "prob_phishing": 0.98, "prediction": "Phishing"}
        ]
        combined_with_url = combine_email_and_url_risks(text_result_low, url_reports, weight_text=0.4, weight_url=0.6)
        self.assertEqual(combined_with_url["prediction"], "Phishing")
        # score = 0.4 * 0.05 + 0.6 * 0.98 = 0.02 + 0.588 = 0.608
        self.assertAlmostEqual(combined_with_url["threat_score"], 0.608, places=3)
        self.assertEqual(combined_with_url["email_risk_level"], "Medium")


class TestThreatIntelCache(unittest.TestCase):
    """Verifies SQLite threat database logic: seeding, lookups, caching, and expiration."""

    @classmethod
    def setUpClass(cls) -> None:
        """Ensure database is initialized."""
        initialize_database()

    def setUp(self) -> None:
        """Clean up test URL entries to ensure test isolation."""
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM url_prediction_cache WHERE url LIKE '%test-cache-url%' OR url LIKE '%expired-cache-url%'")
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        """Clean up test URL entries after test runs."""
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM url_prediction_cache WHERE url LIKE '%test-cache-url%' OR url LIKE '%expired-cache-url%'")
        conn.commit()
        conn.close()

    def test_database_creation(self) -> None:
        """Verifies database files and structures exist."""
        conn = get_connection()
        cursor = conn.cursor()
        
        # Verify table domain_reputation exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='domain_reputation'")
        self.assertIsNotNone(cursor.fetchone())
        
        # Verify table url_prediction_cache exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='url_prediction_cache'")
        self.assertIsNotNone(cursor.fetchone())
        conn.close()

    def test_seed_insertion_and_duplicate_prevention(self) -> None:
        """Verifies seeding inserts unique domains and handles duplicates."""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM domain_reputation WHERE source = 'Seed'")
        count_before = cursor.fetchone()[0]
        
        # Re-run seeding
        seed_legitimate_domains()
        
        cursor.execute("SELECT COUNT(*) FROM domain_reputation WHERE source = 'Seed'")
        count_after = cursor.fetchone()[0]
        
        # Count should remain identical (no duplicates)
        self.assertEqual(count_before, count_after)
        conn.close()

    def test_reputation_lookup(self) -> None:
        """Verifies looking up domains from reputation table."""
        # google.com is seeded as Legitimate
        rep = lookup_domain("google.com")
        self.assertIsNotNone(rep)
        self.assertEqual(rep["status"], "Legitimate")
        self.assertEqual(rep["source"], "Seed")
        
        # Unknown domain
        rep_unknown = lookup_domain("non-existent-domain-xyz.com")
        self.assertIsNone(rep_unknown)

    def test_cache_lifecycle(self) -> None:
        """Verifies cache saving, retrieval, and updates."""
        test_url = "http://test-cache-url.com/login"
        
        # Initial check should be None
        self.assertIsNone(lookup_cached_prediction(test_url))
        
        # Save prediction
        save_prediction(test_url, "Phishing", 95.5, 0.955, "Random Forest")
        
        # Lookup should retrieve it
        cached = lookup_cached_prediction(test_url)
        self.assertIsNotNone(cached)
        self.assertEqual(cached["prediction"], "Phishing")
        self.assertEqual(cached["confidence"], 95.5)
        self.assertEqual(cached["risk_score"], 0.955)
        self.assertEqual(cached["model_name"], "Random Forest")

    def test_cache_expiration(self) -> None:
        """Verifies cleanup of expired cache entries (simulation)."""
        test_url_expired = "http://expired-cache-url.com/home"
        
        # Save prediction
        save_prediction(test_url_expired, "Legitimate", 99.0, 0.01, "Random Forest")
        
        # Manually alter created_at timestamp in database to simulate age > 7 days
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE url_prediction_cache
            SET created_at = datetime('now', '-8 days')
            WHERE url = ?
        """, (test_url_expired,))
        conn.commit()
        conn.close()
        
        # Run cleanup for entries older than 7 days
        deleted = cleanup_expired_cache(days=7)
        self.assertGreaterEqual(deleted, 1)
        
        # Lookup should now be None
        self.assertIsNone(lookup_cached_prediction(test_url_expired))


if __name__ == "__main__":
    unittest.main()
