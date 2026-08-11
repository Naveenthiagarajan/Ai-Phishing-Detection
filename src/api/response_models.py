from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional

class URLScanResponse(BaseModel):
    url: str = Field(..., description="The normalized scanned URL.")
    prediction: str = Field(..., description="The classification decision (Legitimate or Phishing).")
    raw_class: int = Field(..., description="The classification integer (0 = Phishing, 1 = Legitimate).")
    confidence: float = Field(..., description="Confidence percentage.")
    prob_phishing: float = Field(..., description="The estimated probability of phishing.")
    optimal_threshold: float = Field(..., description="The optimal decision boundary boundary.")
    model_name: str = Field(..., description="The name of the classifier model employed.")
    features: Dict[str, Any] = Field(..., description="The 16 structural/lexical features extracted.")
    shap_explanation: Dict[str, Any] = Field(..., description="SHAP feature importance contributions.")
    source: str = Field(..., description="The resolving layer source.")
    prediction_source: str = Field(..., description="The resolving layer source.")
    risk_score: float = Field(..., description="The threat probability score.")
    threat_indicators: List[str] = Field(..., description="List of positive lexical threat indicators.")
    processing_time_ms: float = Field(..., description="The request processing time in milliseconds.")

class EmailScanResponse(BaseModel):
    prediction: str = Field(..., description="The combined text + URL threat decision.")
    confidence: float = Field(..., description="Confidence percentage.")
    risk_level: str = Field(..., description="The risk level rating (Low, Medium, High).")
    threat_keywords: List[str] = Field(..., description="Urgent threat words detected in email body.")
    extracted_urls: List[str] = Field(..., description="List of unique extracted URLs.")
    url_predictions: List[Dict[str, Any]] = Field(..., description="Prediction report details for each extracted URL.")
    combined_score: float = Field(..., description="The integrated weighted threat score.")
    explanation: str = Field(..., description="A breakdown summary of the email threat findings.")
    processing_time_ms: float = Field(..., description="The request processing time in milliseconds.")

class CombinedScanResponse(BaseModel):
    overall_risk_score: float = Field(..., description="The consolidated threat score.")
    threat_level: str = Field(..., description="Overall threat classification level.")
    final_decision: str = Field(..., description="The final action directive (Phishing or Legitimate).")
    reasoning: str = Field(..., description="Integrated reasoning breakdown of email text & URL contributions.")
    processing_time_ms: float = Field(..., description="The request processing time in milliseconds.")

class MetricsSummaryResponse(BaseModel):
    total_requests: int = Field(..., description="Total requests processed by the gateway.")
    url_scans: int = Field(..., description="Total URL scan requests.")
    email_scans: int = Field(..., description="Total Email scan requests.")
    cache_hits: int = Field(..., description="Total prediction cache database hits.")
    cache_misses: int = Field(..., description="Total prediction cache database misses.")
    cache_hit_ratio: float = Field(..., description="Ratio of lookups resolved from the cache.")
    reputation_hits: int = Field(..., description="Total bypasses resolved via the Local Reputation list.")
    ml_predictions: int = Field(..., description="Total model runs.")
    average_latency_ms: float = Field(..., description="Average processing time across all scans.")
    phishing_detected: int = Field(..., description="Total phishing detections.")
    legitimate_detected: int = Field(..., description="Total legitimate classifications.")

class HealthResponse(BaseModel):
    status: str = Field(..., description="Service status.")
    loaded_models: Dict[str, Any] = Field(..., description="Information about active model bundles.")
    model_names: List[str] = Field(..., description="Names of loaded classifier models.")
    training_date: str = Field(..., description="Training dates of active model bundles.")
    cache_status: Dict[str, Any] = Field(..., description="Status check of prediction cache database.")
    database_status: Dict[str, Any] = Field(..., description="Status check of Local Reputation database.")
    api_version: str = Field(..., description="Gateway API release version.")
