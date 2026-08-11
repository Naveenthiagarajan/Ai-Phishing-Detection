"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
Interactive CLI Prediction Tool: predict.py

This script provides an interactive command-line interface to classify URLs as
Legitimate or Phishing, utilizing the shared prediction and SHAP explainability pipeline.
"""

import os
import sys
from typing import Any

# Ensure project root is in the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.model.pipeline import load_model_bundle, predict_url


def print_indicator(label: str, value: Any, warning: bool = False) -> None:
    """Prints a feature indicator, highlighting warnings in red/yellow style text."""
    prefix = "[!] " if warning else "    "
    print(f"{prefix}{label:<28}: {value}")


def main() -> None:
    model_path = "models/phishing_model.joblib"

    # Check if the model has been trained yet
    if not os.path.exists(model_path):
        print("[ERROR] Model file not found at 'models/phishing_model.joblib'.")
        print("[ERROR] Please run 'python train.py' to train and save the best model first.")
        sys.exit(1)

    print("================================================================================")
    print("AI-POWERED REAL-TIME PHISHING DETECTION & PREVENTION FRAMEWORK - Inference CLI")
    print("================================================================================")
    
    # Load the trained model bundle
    try:
        model_bundle = load_model_bundle(model_path)
        print(f"[INFO] Loaded model: {model_bundle['model_name']} (Threshold: {model_bundle['optimal_threshold']:.4f})")
    except Exception as e:
        print(f"[ERROR] Failed to load model bundle: {e}")
        sys.exit(1)

    # Prompt user for input
    try:
        url_input = input("\nEnter URL: ").strip()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting prediction CLI.")
        sys.exit(0)

    if not url_input:
        print("[ERROR] URL cannot be empty.")
        sys.exit(1)

    # Run the reusable prediction pipeline
    try:
        report = predict_url(url_input, model_bundle)
    except Exception as e:
        print(f"[ERROR] Inference execution failed: {e}")
        sys.exit(1)

    pred_label = report["prediction"]
    confidence = report["confidence"]
    features = report["features"]
    shap_info = report["shap_explanation"]

    # 1. Output Inference results
    print("\n" + "="*40)
    print("INFERENCE RESULT")
    print("="*40)
    print(f"Prediction       : {pred_label}")
    print(f"Confidence       : {confidence:.2f}%")
    print(f"Phishing Prob    : {report['prob_phishing']*100:.2f}%")
    print(f"Optimal Threshold: {report['optimal_threshold']*100:.2f}%")
    print(f"Model Employed   : {report['model_name']}")
    print(f"Source           : {report.get('prediction_source', report.get('source', 'Machine Learning Model'))}")
    print("="*40)

    # 2. Display Feature Details
    print("\nExtracted Lexical Features:")
    print_indicator("URL Length", features["url_length"], warning=features["url_length"] > 75)
    print_indicator("Domain Length", features["domain_length"], warning=features["domain_length"] > 25)
    print_indicator("Number of Dots", features["dot_count"], warning=features["dot_count"] > 3)
    print_indicator("Number of Hyphens", features["hyphen_count"], warning=features["hyphen_count"] > 2)
    print_indicator("Number of Slashes", features["slash_count"], warning=features["slash_count"] > 5)
    print_indicator("Number of Digits", features["digit_count"])
    print_indicator("Special Characters", features["special_char_count"])
    print_indicator("Presence of '@'", "Yes" if features["having_at"] == 1 else "No", warning=features["having_at"] == 1)
    print_indicator("Presence of HTTPS", "Yes" if features["having_https"] == 1 else "No", warning=features["having_https"] == 0)
    print_indicator("Presence of IP Address", "Yes" if features["having_ip"] == 1 else "No", warning=features["having_ip"] == 1)
    print_indicator("Number of Subdomains", features["subdomain_count"], warning=features["subdomain_count"] >= 3)
    print_indicator("Suspicious Keywords", features["suspicious_keywords_count"], warning=features["suspicious_keywords_count"] > 0)
    print_indicator("URL Shannon Entropy", f"{features['url_entropy']:.4f}", warning=features["url_entropy"] > 4.2)
    print_indicator("Path Length", features["path_length"])
    print_indicator("Query Length", features["query_length"])
    print_indicator("TLD Extracted", features["tld"])

    # 3. Print SHAP Explanations
    print("\n" + "="*40)
    print("SHAP MODEL EXPLAINABILITY REPORT")
    print("="*40)
    
    pred_src = report.get("prediction_source", report.get("source", "Machine Learning Model"))
    if pred_src in ("Prediction Cache", "Local Reputation Database"):
        print(f"SHAP explanation bypassed (Resolved via {pred_src}).")
    else:
        contributions = shap_info.get("contributions", {})
        if contributions:
            print("Feature Contributions (Sorted by Magnitude of Impact):")
            for feat, val in contributions.items():
                direction = "Towards Phishing [PHISH]" if val > 0 else "Towards Legitimate [SAFE]"
                print(f"  - {feat:<28}: {val:+.4f} ({direction})")

            print("\nLexical Threat Indicators (Drive towards Phishing):")
            pos_inds = shap_info.get("positive_indicators", [])
            if pos_inds:
                for feat in pos_inds:
                    print(f"  - [WARNING] {feat} shows a positive attribution score.")
            else:
                print("  - None detected.")

            print("\nLegitimate indicators (Drive towards SAFE):")
            neg_inds = shap_info.get("negative_indicators", [])
            if neg_inds:
                for feat in neg_inds:
                    print(f"  - [SAFE] {feat} shows a protective negative attribution score.")
            else:
                print("  - None detected.")
        else:
            print("[WARNING] SHAP explanation was not constructed during training.")
    print("="*40)


if __name__ == "__main__":
    main()
