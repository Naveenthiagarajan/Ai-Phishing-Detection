import threading
from typing import List, Dict, Any

class MetricsTracker:
    """
    Thread-safe tracker to maintain API telemetry counters, cache ratios,
    and average latencies in memory during runtime.
    """
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.total_requests = 0
        self.url_scans = 0
        self.email_scans = 0
        self.cache_hits = 0
        self.cache_misses = 0
        self.reputation_hits = 0
        self.ml_predictions = 0
        self.phishing_detected = 0
        self.legitimate_detected = 0
        self.latencies: List[float] = []

    def record_request(self, scan_type: str, prediction_source: str, is_phishing: bool, latency_ms: float) -> None:
        """
        Atomically records telemetry metrics for an individual request.
        """
        with self.lock:
            self.total_requests += 1
            if scan_type == "url":
                self.url_scans += 1
            elif scan_type == "email":
                self.email_scans += 1
            elif scan_type == "combined":
                # A combined scan increments request and both scan types as it runs both pipelines
                self.url_scans += 1
                self.email_scans += 1

            if prediction_source == "Prediction Cache":
                self.cache_hits += 1
            elif prediction_source == "Local Reputation Database":
                self.reputation_hits += 1
            elif prediction_source == "Machine Learning Model":
                self.cache_misses += 1
                self.ml_predictions += 1

            if is_phishing:
                self.phishing_detected += 1
            else:
                self.legitimate_detected += 1

            self.latencies.append(latency_ms)

    def get_summary(self) -> Dict[str, Any]:
        """
        Computes and returns a summary snapshot of all runtime telemetry.
        """
        with self.lock:
            total_lookups = self.cache_hits + self.cache_misses
            hit_ratio = float(self.cache_hits) / total_lookups if total_lookups > 0 else 0.0
            avg_latency = sum(self.latencies) / len(self.latencies) if self.latencies else 0.0
            
            return {
                "total_requests": self.total_requests,
                "url_scans": self.url_scans,
                "email_scans": self.email_scans,
                "cache_hits": self.cache_hits,
                "cache_misses": self.cache_misses,
                "cache_hit_ratio": round(hit_ratio, 4),
                "reputation_hits": self.reputation_hits,
                "ml_predictions": self.ml_predictions,
                "average_latency_ms": round(avg_latency, 2),
                "phishing_detected": self.phishing_detected,
                "legitimate_detected": self.legitimate_detected
            }

# Instantiate global singleton metrics tracker
metrics_tracker = MetricsTracker()
