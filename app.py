"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
FastAPI Service Interface: app.py

This script exposes a REST API offering real-time threat analysis and SHAP explainability.
It serves as the main integration endpoint for React dashboards, browser extensions,
and threat intelligence sync workers.
"""

import os
import sys
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, HttpUrl, Field
from typing import Dict, Any

# Ensure project root is in the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.model.pipeline import load_model_bundle, predict_url
from src.preprocessing.load_dataset import is_valid_url

# Define input schema
class ScanRequest(BaseModel):
    url: str = Field(..., description="The raw URL string to evaluate for phishing indicators.")


# Define output response schema
class ScanResponse(BaseModel):
    url: str
    prediction: str
    raw_class: int
    confidence: float
    prob_phishing: float
    optimal_threshold: float
    model_name: str
    features: Dict[str, Any]
    shap_explanation: Dict[str, Any]


# Initialize FastAPI application
app = FastAPI(
    title="Phishing Detection Core API",
    description="AI-Powered Real-Time Phishing Detection and Prevention Framework (Phase 1 Engine)",
    version="1.0.0"
)

# Global cached model bundle
model_bundle = None
MODEL_PATH = "models/phishing_model.joblib"


@app.on_event("startup")
def load_framework_model() -> None:
    """Loads and caches the model bundle once on application startup."""
    global model_bundle
    if not os.path.exists(MODEL_PATH):
        print(f"[WARNING] Model bundle not found at {MODEL_PATH}. You must train the model first by running 'train.py'.")
        # Do not raise error to allow startup, but subsequent scans will fail gracefully
        return
        
    try:
        model_bundle = load_model_bundle(MODEL_PATH)
        print(f"[INFO] Loaded model bundle: {model_bundle['model_name']} (Optimal Threshold: {model_bundle['optimal_threshold']:.4f})")
    except Exception as e:
        print(f"[ERROR] Failed to load model bundle during startup: {e}")


@app.get("/health", status_code=status.HTTP_200_OK)
def health_check() -> Dict[str, str]:
    """Returns the service health status and loaded model details."""
    global model_bundle
    if model_bundle is None:
        return {
            "status": "warning",
            "message": "FastAPI service is running, but the machine learning model is not loaded. Train the model by running 'train.py'."
        }
    return {
        "status": "healthy",
        "loaded_model": model_bundle["model_name"],
        "training_date": model_bundle.get("training_date", "unknown"),
        "optimal_threshold": str(model_bundle.get("optimal_threshold", 0.5))
    }


@app.post(
    "/scan/url",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Scan URL for Phishing",
    description="Processes the URL locally, extracts 16 features, performs classification via the optimized model, and returns SHAP explanation metrics."
)
def scan_url(request: ScanRequest) -> Dict[str, Any]:
    """
    Scans a user-provided URL and returns classification and lexical explanation values.

    Args:
        request (ScanRequest): Input URL parameters.

    Returns:
        Dict[str, Any]: Detailed model prediction results and lexical contributions.
    """
    global model_bundle
    if model_bundle is None:
        # Attempt reloading once in case the model was trained while app was running
        if os.path.exists(MODEL_PATH):
            try:
                model_bundle = load_model_bundle(MODEL_PATH)
            except Exception as e:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"Inference model is unavailable. Error loading bundle: {e}"
                )
        else:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Inference model is unavailable. Please run 'train.py' to generate the model bundle."
            )

    url_str = request.url.strip()

    # Validate URL structure
    if not is_valid_url(url_str):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid URL schema. A valid URL must begin with http:// or https:// and contain a valid domain name."
        )

    try:
        # Run prediction pipeline
        scan_report = predict_url(url_str, model_bundle)
        return scan_report
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error executing model pipeline scan: {e}"
        )
