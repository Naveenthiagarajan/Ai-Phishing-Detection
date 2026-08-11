"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
Reusable Prediction Pipeline: src/model/pipeline.py

This module provides a unified interface for URL prediction and explainability.
It is shared across the training script, CLI prediction tool, and FastAPI service.
"""

import os
import joblib
import pandas as pd
import numpy as np
from typing import Dict, Any, List, Optional
import shap
import tldextract
from datetime import datetime, timezone

from src.feature_extraction.extract_features import extract_features, normalize_url
from src.threat_intel.local_db import lookup_cached_prediction, lookup_domain, save_prediction


def load_model_bundle(model_path: str = "models/phishing_model.joblib") -> Dict[str, Any]:
    """
    Loads the serialized model bundle from the filesystem.

    Args:
        model_path (str): Path to the saved .joblib bundle.

    Returns:
        Dict[str, Any]: The loaded model bundle containing model, feature columns,
                        TLD mappings, threshold, and SHAP explainer.
    """
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model bundle not found at: {model_path}")
    return joblib.load(model_path)


def predict_url(url: str, bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runs inference on a raw URL, evaluating cache and reputation layers first,
    then falling back to the ML model and saving to cache.

    Args:
        url (str): The raw URL string.
        bundle (Dict[str, Any]): The loaded model bundle.

    Returns:
        Dict[str, Any]: A detailed threat report with predictions, probabilities,
                        and feature explanations.
    """
    # 1. Normalize URL
    normalized_url = normalize_url(url)
    
    # 2. Extract Domain
    ext = tldextract.extract(normalized_url)
    if hasattr(ext, "top_domain_under_public_suffix") and ext.top_domain_under_public_suffix:
        domain = ext.top_domain_under_public_suffix
    elif hasattr(ext, "registered_domain") and ext.registered_domain:
        domain = ext.registered_domain
    else:
        domain = ext.domain
    
    # 3. Check Prediction Cache
    cached = lookup_cached_prediction(normalized_url)
    if cached:
        # Check cache expiration (7 days)
        try:
            created_at_dt = datetime.strptime(cached["created_at"], "%Y-%m-%d %H:%M:%S")
            age_days = (datetime.now(timezone.utc).replace(tzinfo=None) - created_at_dt).days
        except Exception:
            age_days = 0
            
        if age_days < 7:
            # Cache hit! Extract features and return immediately
            raw_features = extract_features(normalized_url)
            return {
                "url": normalized_url,
                "prediction": cached["prediction"],
                "raw_class": 0 if cached["prediction"] == "Phishing" else 1,
                "confidence": cached["confidence"],
                "prob_phishing": cached["risk_score"],
                "optimal_threshold": bundle.get("optimal_threshold", 0.5),
                "model_name": cached["model_name"],
                "features": raw_features,
                "shap_explanation": {
                    "contributions": {},
                    "positive_indicators": [],
                    "negative_indicators": []
                },
                "source": "Prediction Cache",
                "prediction_source": "Prediction Cache"
            }

    # Extract features for check
    raw_features = extract_features(normalized_url)

    # 4. Check Domain Reputation Database
    reputation = lookup_domain(domain)
    if reputation and reputation["status"] == "Legitimate":
        # Check for obvious lexical anomalies:
        # short URL (url_length < 75), HTTPS (having_https == 1),
        # no suspicious keywords (suspicious_keywords_count == 0),
        # normal entropy (url_entropy < 4.5), no excessive hyphens (hyphen_count <= 1)
        no_anomalies = (
            raw_features["url_length"] < 75 and
            raw_features["having_https"] == 1 and
            raw_features["suspicious_keywords_count"] == 0 and
            raw_features["url_entropy"] < 4.5 and
            raw_features["hyphen_count"] <= 1
        )
        if no_anomalies:
            # Return reputation result immediately and save to cache
            pred_label = "Legitimate"
            confidence = 100.0
            prob_phishing = 0.0
            model_name = "Local Reputation Database"
            
            save_prediction(normalized_url, pred_label, confidence, prob_phishing, model_name)
            
            return {
                "url": normalized_url,
                "prediction": pred_label,
                "raw_class": 1,
                "confidence": confidence,
                "prob_phishing": prob_phishing,
                "optimal_threshold": bundle.get("optimal_threshold", 0.5),
                "model_name": model_name,
                "features": raw_features,
                "shap_explanation": {
                    "contributions": {},
                    "positive_indicators": [],
                    "negative_indicators": []
                },
                "source": "Local Reputation Database",
                "prediction_source": "Local Reputation Database"
            }

    # 5. Extract and align configuration from model bundle (Machine Learning fallback)
    model = bundle["model"]
    feature_cols = bundle["feature_cols"]
    tld_mapping = bundle["tld_mapping"]
    optimal_threshold = bundle.get("optimal_threshold", 0.5)
    model_name = bundle.get("model_name", "Unknown Classifier")

    # Encode TLD using saved mapping
    tld_str = raw_features["tld"]
    tld_encoded = tld_mapping.get(tld_str, 0)
    
    processed_features = raw_features.copy()
    processed_features["tld_encoded"] = tld_encoded

    if "tld" in processed_features:
        del processed_features["tld"]

    df_vector = pd.DataFrame([processed_features])
    df_vector_aligned = df_vector[feature_cols]

    # Model Inference
    classes = list(model.classes_)
    class_0_idx = classes.index(0) if 0 in classes else 0  # Phishing
    class_1_idx = classes.index(1) if 1 in classes else 1  # Legitimate
    
    proba_array = model.predict_proba(df_vector_aligned)[0]
    prob_phishing = float(proba_array[class_0_idx])

    raw_class = 0 if prob_phishing >= optimal_threshold else 1
    pred_label = "Phishing" if raw_class == 0 else "Legitimate"

    if raw_class == 0:
        confidence = prob_phishing * 100
    else:
        confidence = (1 - prob_phishing) * 100

    # SHAP Explainability
    shap_explanation = {
        "contributions": {},
        "positive_indicators": [],
        "negative_indicators": []
    }
    
    explainer = bundle.get("shap_explainer", None)
    if explainer is not None:
        try:
            shap_output = explainer(df_vector_aligned)
            shap_raw_values = shap_output.values[0]

            if len(shap_raw_values.shape) == 2 and shap_raw_values.shape[1] == 2:
                contributions = shap_raw_values[:, class_0_idx]
            else:
                contributions = -1.0 * shap_raw_values

            shap_dict = {}
            for col, val in zip(feature_cols, contributions):
                shap_dict[col] = float(val)

            pos_inds = [feat for feat, val in shap_dict.items() if val > 0]
            neg_inds = [feat for feat, val in shap_dict.items() if val < 0]

            sorted_contributions = dict(sorted(shap_dict.items(), key=lambda x: abs(x[1]), reverse=True))

            shap_explanation = {
                "contributions": sorted_contributions,
                "positive_indicators": pos_inds,
                "negative_indicators": neg_inds
            }
        except Exception as e:
            print(f"[WARNING] SHAP explanation failed: {e}")

    # Compile the final result dictionary
    result = {
        "url": normalized_url,
        "prediction": pred_label,
        "raw_class": raw_class,
        "confidence": round(confidence, 2),
        "prob_phishing": round(prob_phishing, 4),
        "optimal_threshold": round(optimal_threshold, 4),
        "model_name": model_name,
        "features": raw_features,
        "shap_explanation": shap_explanation,
        "source": "Machine Learning Model",
        "prediction_source": "Machine Learning Model"
    }
    
    # Save result into cache
    save_prediction(normalized_url, pred_label, round(confidence, 2), round(prob_phishing, 4), model_name)
    
    return result
