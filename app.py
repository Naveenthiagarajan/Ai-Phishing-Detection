"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
FastAPI Service Interface: app.py

This script exposes a REST API offering real-time threat analysis and SHAP explainability.
It serves as the main integration endpoint for React dashboards, browser extensions,
and threat intelligence sync workers.
"""

import os
import sys
import time
import datetime
from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from typing import Dict, Any, List

# Ensure project root is in the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.model.pipeline import load_model_bundle, predict_url
from src.preprocessing.load_dataset import is_valid_url
from src.threat_intel.local_db import initialize_database, get_connection

# Import email_nlp modules
from src.email_nlp.nlp_classifier import load_nlp_model_bundle, predict_email_text
from src.email_nlp.email_parser import extract_urls_from_text
from src.email_nlp.risk_combiner import combine_email_and_url_risks

# Import Pydantic models & metrics tracker
from src.api.request_models import ScanURLRequest, ScanEmailRequest, ScanCombinedRequest
from src.api.response_models import URLScanResponse, EmailScanResponse, CombinedScanResponse, MetricsSummaryResponse, HealthResponse
from src.api.metrics import metrics_tracker

# Initialize FastAPI application
app = FastAPI(
    title="Phishing Detection Gateway API",
    description="AI-Powered Real-Time Phishing Detection and Prevention Framework (Unified Security Gateway)",
    version="2.0.0"
)

# CORS middleware config to allow extensions and dashboards to connect
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global cached model bundles
model_bundle = None
email_model_bundle = None

MODEL_PATH = "models/phishing_model.joblib"
EMAIL_MODEL_PATH = "models/email_nlp_model.joblib"


@app.on_event("startup")
def load_framework_model() -> None:
    """Loads and caches model bundles once on startup and initializes local database."""
    # 1. Initialize threat database
    try:
        initialize_database()
        print("[INFO] SQLite threat intelligence database initialized successfully.")
    except Exception as e:
        print(f"[ERROR] Failed to initialize SQLite database: {e}")

    # 2. Load URL model bundle
    global model_bundle
    if os.path.exists(MODEL_PATH):
        try:
            model_bundle = load_model_bundle(MODEL_PATH)
            print(f"[INFO] Loaded URL model bundle: {model_bundle['model_name']} (Optimal Threshold: {model_bundle['optimal_threshold']:.4f})")
        except Exception as e:
            print(f"[ERROR] Failed to load URL model bundle during startup: {e}")

    # 3. Load Email NLP model bundle
    global email_model_bundle
    if os.path.exists(EMAIL_MODEL_PATH):
        try:
            email_model_bundle = load_nlp_model_bundle(EMAIL_MODEL_PATH)
            print(f"[INFO] Loaded Email NLP model bundle: {email_model_bundle['model_name']} (Optimal Threshold: {email_model_bundle['optimal_threshold']:.4f})")
        except Exception as e:
            print(f"[ERROR] Failed to load Email NLP model bundle during startup: {e}")


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request, exc):
    """Overrides standard pydantic validation exceptions to return detailed bad request codes."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": "Validation error: missing or malformed request parameters.", "errors": exc.errors()}
    )


@app.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    tags=["System"],
    summary="Get Health Status",
    description="Returns the service health status, API version, and loaded classifier models metadata."
)
def health_check() -> Dict[str, Any]:
    global model_bundle, email_model_bundle
    
    # Check cache and reputation DB connections
    cache_status = {"status": "offline", "error": None}
    db_status = {"status": "offline", "error": None}
    
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM url_prediction_cache")
        cached_count = cursor.fetchone()[0]
        cache_status = {"status": "online", "cached_records": cached_count}
        
        cursor.execute("SELECT COUNT(*) FROM domain_reputation")
        reputation_count = cursor.fetchone()[0]
        db_status = {"status": "online", "reputation_records": reputation_count}
        conn.close()
    except Exception as err:
        cache_status["error"] = str(err)
        db_status["error"] = str(err)

    model_names = []
    loaded_models = {}
    
    if model_bundle is not None:
        model_names.append(model_bundle["model_name"])
        loaded_models["url_model"] = {
            "name": model_bundle["model_name"],
            "threshold": model_bundle["optimal_threshold"],
            "features_count": len(model_bundle["feature_cols"])
        }
        
    if email_model_bundle is not None:
        model_names.append(email_model_bundle["model_name"])
        loaded_models["email_model"] = {
            "name": email_model_bundle["model_name"],
            "threshold": email_model_bundle["optimal_threshold"]
        }

    status_str = "healthy" if len(model_names) == 2 else "warning"
    training_date = model_bundle.get("training_date", "unknown") if model_bundle else "unknown"

    return {
        "status": status_str,
        "loaded_models": loaded_models,
        "model_names": model_names,
        "training_date": training_date,
        "cache_status": cache_status,
        "database_status": db_status,
        "api_version": "2.0.0"
    }


@app.post(
    "/scan/url",
    response_model=URLScanResponse,
    status_code=status.HTTP_200_OK,
    tags=["Scan"],
    summary="Scan URL for Phishing",
    description="Processes the URL locally, extracts 16 features, performs classification via the optimized model, and returns SHAP explanation metrics."
)
def scan_url(request: ScanURLRequest) -> Dict[str, Any]:
    global model_bundle
    if model_bundle is None:
        # Reload attempt
        if os.path.exists(MODEL_PATH):
            try:
                model_bundle = load_model_bundle(MODEL_PATH)
            except Exception as e:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"URL Classifier model is unavailable. Error loading bundle: {e}"
                )
        else:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="URL Classifier model is unavailable. Please run 'train.py' to generate the model bundle."
            )

    url_str = request.url.strip()

    # Validate URL structure
    if not is_valid_url(url_str):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid URL schema. A valid URL must begin with http:// or https:// and contain a valid domain name."
        )

    start_time = time.time()
    try:
        scan_report = predict_url(url_str, model_bundle)
        processing_time_ms = (time.time() - start_time) * 1000

        pred_source = scan_report.get("prediction_source", "Machine Learning Model")
        prediction = scan_report.get("prediction", "Legitimate")
        risk_score = scan_report.get("prob_phishing", 0.0)

        # Extract positive SHAP contributions as candidates for threat indicators
        shap_explanation = scan_report.get("shap_explanation", {})
        raw_indicators = shap_explanation.get("positive_indicators", [])
        
        # If SHAP is empty (e.g. cache/DB hit), fall back to evaluating all feature keys
        if not raw_indicators:
            features = scan_report.get("features", {})
            raw_indicators = list(features.keys()) if features else []

        # Filter candidates based on actual threat value thresholds
        features = scan_report.get("features", {})
        threat_indicators = []
        if features:
            for ind in raw_indicators:
                if ind == "having_ip" and features.get("having_ip", 0) == 1:
                    threat_indicators.append("having_ip")
                elif ind == "having_at" and features.get("having_at", 0) == 1:
                    threat_indicators.append("having_at")
                elif ind == "having_https" and features.get("having_https", 1) == 0:
                    threat_indicators.append("missing_https")
                elif ind == "suspicious_keywords_count" and features.get("suspicious_keywords_count", 0) > 0:
                    threat_indicators.append("suspicious_keywords")
                elif ind == "hyphen_count" and features.get("hyphen_count", 0) > 2:
                    threat_indicators.append("excessive_hyphens")
                elif ind == "dot_count" and features.get("dot_count", 0) > 3:
                    threat_indicators.append("excessive_dots")
                elif ind == "slash_count" and features.get("slash_count", 0) > 5:
                    threat_indicators.append("excessive_slashes")
                elif ind == "subdomain_count" and features.get("subdomain_count", 0) >= 3:
                    threat_indicators.append("excessive_subdomains")
                elif ind == "url_length" and features.get("url_length", 0) > 75:
                    threat_indicators.append("excessive_url_length")
                elif ind == "domain_length" and features.get("domain_length", 0) > 25:
                    threat_indicators.append("excessive_domain_length")
                elif ind == "url_entropy" and features.get("url_entropy", 0.0) > 4.2:
                    threat_indicators.append("high_url_entropy")
                elif ind == "digit_count" and features.get("digit_count", 0) > 10:
                    threat_indicators.append("excessive_digits")
                elif ind == "special_char_count" and features.get("special_char_count", 0) > 5:
                    threat_indicators.append("excessive_special_characters")
                elif ind == "query_length" and features.get("query_length", 0) > 30:
                    threat_indicators.append("excessive_query_length")
                elif ind == "path_length" and features.get("path_length", 0) > 50:
                    threat_indicators.append("excessive_path_length")

        # Record metrics telemetry
        metrics_tracker.record_request(
            scan_type="url",
            prediction_source=pred_source,
            is_phishing=(prediction == "Phishing"),
            latency_ms=processing_time_ms
        )

        # Assemble unified response dictionary matching URLScanResponse schema
        return {
            "url": scan_report["url"],
            "prediction": prediction,
            "raw_class": scan_report["raw_class"],
            "confidence": scan_report["confidence"],
            "prob_phishing": risk_score,
            "optimal_threshold": scan_report["optimal_threshold"],
            "model_name": scan_report["model_name"],
            "features": scan_report["features"],
            "shap_explanation": shap_explanation,
            "source": scan_report.get("source", pred_source),
            "prediction_source": pred_source,
            "risk_score": risk_score,
            "threat_indicators": threat_indicators,
            "processing_time_ms": round(processing_time_ms, 2)
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error executing model pipeline scan: {e}"
        )


@app.post(
    "/scan/email",
    response_model=EmailScanResponse,
    status_code=status.HTTP_200_OK,
    tags=["Scan"],
    summary="Scan Email Content",
    description="Parses email body, cleans HTML, runs the NLP classifier, extracts and scans embedded URLs, and merges scores."
)
def scan_email(request: ScanEmailRequest) -> Dict[str, Any]:
    global model_bundle, email_model_bundle
    
    if not request.email or not request.email.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Email body content cannot be empty."
        )

    # Lazy loading fallback for email NLP model bundle
    if email_model_bundle is None:
        if os.path.exists(EMAIL_MODEL_PATH):
            try:
                email_model_bundle = load_nlp_model_bundle(EMAIL_MODEL_PATH)
            except Exception as e:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"Email NLP model is unavailable. Error loading bundle: {e}"
                )
        else:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Email NLP model is unavailable. Please train it first."
            )

    # Lazy loading fallback for URL model bundle
    if model_bundle is None and os.path.exists(MODEL_PATH):
        try:
            model_bundle = load_model_bundle(MODEL_PATH)
        except Exception:
            pass

    start_time = time.time()
    try:
        email_body = request.email
        
        # 1. Run Email NLP Model
        text_result = predict_email_text(email_body, email_model_bundle)
        
        # 2. Extract URLs
        extracted_urls = extract_urls_from_text(email_body)
        
        # 3. Scan extracted URLs using existing URL prediction pipeline
        url_predictions = []
        for url in extracted_urls:
            if model_bundle is not None:
                try:
                    url_rep = predict_url(url, model_bundle)
                    url_predictions.append(url_rep)
                except Exception as url_err:
                    print(f"[WARNING] Failed to scan extracted URL {url}: {url_err}")
            
        # 4. Combine Scores
        combined_result = combine_email_and_url_risks(text_result, url_predictions, weight_text=0.4, weight_url=0.6)
        
        processing_time_ms = (time.time() - start_time) * 1000
        
        # Record metrics telemetry
        is_phish = (combined_result["prediction"] == "Phishing")
        metrics_tracker.record_request(
            scan_type="email",
            prediction_source="Machine Learning Model",
            is_phishing=is_phish,
            latency_ms=processing_time_ms
        )
        
        return {
            "prediction": combined_result["prediction"],
            "confidence": combined_result["confidence"],
            "risk_level": combined_result["email_risk_level"],
            "threat_keywords": text_result.get("threat_keywords", []),
            "extracted_urls": extracted_urls,
            "url_predictions": url_predictions,
            "combined_score": combined_result["threat_score"],
            "explanation": combined_result["explanation"],
            "processing_time_ms": round(processing_time_ms, 2)
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error executing email NLP scan: {e}"
        )


@app.post(
    "/scan/combined",
    response_model=CombinedScanResponse,
    status_code=status.HTTP_200_OK,
    tags=["Scan"],
    summary="Combined Email and URL Scan",
    description="Processes both a URL and an email text block together using both the URL model and Email NLP models."
)
def scan_combined(request: ScanCombinedRequest) -> Dict[str, Any]:
    global model_bundle, email_model_bundle
    
    if not request.url and not request.email:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one of 'url' or 'email' parameters must be provided."
        )

    # Lazy loading fallback
    if email_model_bundle is None and os.path.exists(EMAIL_MODEL_PATH):
        try:
            email_model_bundle = load_nlp_model_bundle(EMAIL_MODEL_PATH)
        except Exception:
            pass
            
    if model_bundle is None and os.path.exists(MODEL_PATH):
        try:
            model_bundle = load_model_bundle(MODEL_PATH)
        except Exception:
            pass

    start_time = time.time()
    try:
        url_input = request.url.strip() if request.url else None
        email_input = request.email if request.email else None
        
        overall_risk_score = 0.0
        threat_level = "Low"
        final_decision = "Legitimate"
        reasoning = ""
        
        # Scenario A: Both URL and Email provided
        if url_input and email_input:
            if email_model_bundle is None:
                raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Email NLP model is unavailable.")
                
            text_result = predict_email_text(email_input, email_model_bundle)
            extracted_urls = extract_urls_from_text(email_input)
            
            # Combine explicitly passed URL and extracted URLs
            all_urls = list(set([url_input] + extracted_urls))
            
            url_predictions = []
            for u in all_urls:
                if model_bundle is not None:
                    url_predictions.append(predict_url(u, model_bundle))
                    
            combined = combine_email_and_url_risks(text_result, url_predictions, weight_text=0.4, weight_url=0.6)
            overall_risk_score = combined["threat_score"]
            threat_level = combined["email_risk_level"]
            final_decision = combined["prediction"]
            reasoning = f"Combined Scan. Email text threat score: {text_result['threat_score']:.4f}. Checked URL '{url_input}' and {len(extracted_urls)} extracted URLs. Explanation: {combined['explanation']}"
            
        # Scenario B: Only Email provided
        elif email_input:
            if email_model_bundle is None:
                raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Email NLP model is unavailable.")
                
            text_result = predict_email_text(email_input, email_model_bundle)
            extracted_urls = extract_urls_from_text(email_input)
            
            url_predictions = []
            for u in extracted_urls:
                if model_bundle is not None:
                    url_predictions.append(predict_url(u, model_bundle))
                    
            combined = combine_email_and_url_risks(text_result, url_predictions, weight_text=0.4, weight_url=0.6)
            overall_risk_score = combined["threat_score"]
            threat_level = combined["email_risk_level"]
            final_decision = combined["prediction"]
            reasoning = f"Email NLP scan with {len(extracted_urls)} extracted URLs. Explanation: {combined['explanation']}"
            
        # Scenario C: Only URL provided
        else:
            if model_bundle is None:
                raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="URL model is unavailable.")
                
            if not is_valid_url(url_input):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Invalid URL schema. A valid URL must begin with http:// or https:// and contain a valid domain name."
                )
                
            scan_report = predict_url(url_input, model_bundle)
            overall_risk_score = scan_report["prob_phishing"]
            final_decision = scan_report["prediction"]
            threat_level = "High" if final_decision == "Phishing" else "Low"
            reasoning = f"Evaluated URL threat risk. Source: {scan_report.get('prediction_source', 'Model')}."

        processing_time_ms = (time.time() - start_time) * 1000
        
        # Record metrics telemetry
        is_phish = (final_decision == "Phishing")
        metrics_tracker.record_request(
            scan_type="combined",
            prediction_source="Machine Learning Model",
            is_phishing=is_phish,
            latency_ms=processing_time_ms
        )
        
        return {
            "overall_risk_score": round(overall_risk_score, 4),
            "threat_level": threat_level,
            "final_decision": final_decision,
            "reasoning": reasoning,
            "processing_time_ms": round(processing_time_ms, 2)
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error executing combined threat scan: {e}"
        )


@app.get(
    "/metrics/summary",
    response_model=MetricsSummaryResponse,
    status_code=status.HTTP_200_OK,
    tags=["System"],
    summary="Get System Metrics",
    description="Returns aggregate real-time metrics, including scans counts, prediction source checks, hit ratios, and average latency."
)
def get_metrics_summary() -> Dict[str, Any]:
    return metrics_tracker.get_summary()


@app.get(
    "/cache/stats",
    status_code=status.HTTP_200_OK,
    tags=["Cache"],
    summary="Get Cache Stats (Legacy)",
    description="Backward-compatible endpoint returning prediction cache and reputation database statistics."
)
def get_cache_stats() -> Dict[str, Any]:
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM url_prediction_cache")
        cached_urls = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM domain_reputation")
        reputation_domains = cursor.fetchone()[0]
        conn.close()
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))
        
    summary = metrics_tracker.get_summary()
    return {
        "cached_urls_count": cached_urls,
        "reputation_domains_count": reputation_domains,
        "cache_hit_ratio": summary["cache_hit_ratio"],
        "total_lookups": summary["total_requests"],
        "cache_hits": summary["cache_hits"],
        "cache_misses": summary["cache_misses"]
    }


@app.get(
    "/cache/history",
    status_code=status.HTTP_200_OK,
    tags=["Cache"],
    summary="Get Cache Query History (Legacy)",
    description="Backward-compatible endpoint returning the last 10 entries from the prediction cache database."
)
def get_cache_history() -> List[Dict[str, Any]]:
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT url, prediction, confidence, risk_score, model_name, created_at
            FROM url_prediction_cache
            ORDER BY created_at DESC
            LIMIT 10
        """)
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


# Dashboard static files mounting and template serving
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

# Mount static files folder
app.mount("/static", StaticFiles(directory="src/dashboard/static"), name="static")

@app.get("/", response_class=FileResponse, tags=["UI"], summary="Serve Security Dashboard")
def serve_dashboard() -> FileResponse:
    """
    Serves the premium glassmorphic cybersecurity SOC-style dashboard interface.
    """
    return FileResponse("src/dashboard/templates/index.html")

