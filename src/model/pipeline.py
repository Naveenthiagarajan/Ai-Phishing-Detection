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

from src.feature_extraction.extract_features import extract_features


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
    Runs inference on a raw URL, evaluating features against the optimized
    decision threshold and generating SHAP explanation values.

    Args:
        url (str): The raw URL string.
        bundle (Dict[str, Any]): The loaded model bundle.

    Returns:
        Dict[str, Any]: A detailed threat report with predictions, probabilities,
                        and feature explanations.
    """
    # 1. Extract raw features
    raw_features = extract_features(url)
    
    # 2. Extract and align configuration from model bundle
    model = bundle["model"]
    feature_cols = bundle["feature_cols"]
    tld_mapping = bundle["tld_mapping"]
    optimal_threshold = bundle.get("optimal_threshold", 0.5)
    model_name = bundle.get("model_name", "Unknown Classifier")

    # 3. Encode TLD using saved mapping
    tld_str = raw_features["tld"]
    # Unseen TLDs map to 0 (other)
    tld_encoded = tld_mapping.get(tld_str, 0)
    
    # Compile full feature dict including tld_encoded
    processed_features = raw_features.copy()
    processed_features["tld_encoded"] = tld_encoded

    # Remove original string 'tld'
    if "tld" in processed_features:
        del processed_features["tld"]

    # 4. Align features into the exact training column list and order
    df_vector = pd.DataFrame([processed_features])
    df_vector_aligned = df_vector[feature_cols]

    # 5. Model Inference
    # Check classes
    classes = list(model.classes_)
    class_0_idx = classes.index(0) if 0 in classes else 0  # Phishing
    class_1_idx = classes.index(1) if 1 in classes else 1  # Legitimate
    print(f"[AUDIT INFERENCE] Loaded model class ordering: {classes}")
    
    proba_array = model.predict_proba(df_vector_aligned)[0]
    prob_phishing = float(proba_array[class_0_idx])

    # Classify based on the optimized decision threshold
    # If phishing probability >= threshold, predict Phishing (0), else Legitimate (1)
    raw_class = 0 if prob_phishing >= optimal_threshold else 1
    pred_label = "Phishing" if raw_class == 0 else "Legitimate"

    # Calculate prediction confidence
    if raw_class == 0:
        confidence = prob_phishing * 100
    else:
        confidence = (1 - prob_phishing) * 100

    # 6. SHAP Explainability
    shap_explanation = {
        "contributions": {},
        "positive_indicators": [],
        "negative_indicators": []
    }
    
    explainer = bundle.get("shap_explainer", None)
    if explainer is not None:
        try:
            # Generate SHAP values for the input row
            shap_output = explainer(df_vector_aligned)
            shap_raw_values = shap_output.values[0]

            # Handle 3D SHAP output (samples, features, classes) common in multi-class tree models
            if len(shap_raw_values.shape) == 2 and shap_raw_values.shape[1] == 2:
                # Select Class 0 (Phishing) contributions
                contributions = shap_raw_values[:, class_0_idx]
            else:
                # 1D array representing Class 1 (Legitimate) contributions.
                # Invert to represent Class 0 (Phishing) contributions.
                contributions = -1.0 * shap_raw_values

            # Map contributions to feature names
            shap_dict = {}
            for col, val in zip(feature_cols, contributions):
                shap_dict[col] = float(val)

            # Separate positive and negative contributors
            pos_inds = [feat for feat, val in shap_dict.items() if val > 0]
            neg_inds = [feat for feat, val in shap_dict.items() if val < 0]

            # Sort features by absolute contribution magnitude
            sorted_contributions = dict(sorted(shap_dict.items(), key=lambda x: abs(x[1]), reverse=True))

            shap_explanation = {
                "contributions": sorted_contributions,
                "positive_indicators": pos_inds,
                "negative_indicators": neg_inds
            }
        except Exception as e:
            # Fallback if SHAP fails due to versioning/model differences
            print(f"[WARNING] SHAP explanation failed: {e}")

    # Compile the final result dictionary
    result = {
        "url": url,
        "prediction": pred_label,
        "raw_class": raw_class,
        "confidence": round(confidence, 2),
        "prob_phishing": round(prob_phishing, 4),
        "optimal_threshold": round(optimal_threshold, 4),
        "model_name": model_name,
        "features": raw_features,
        "shap_explanation": shap_explanation
    }
    
    return result
