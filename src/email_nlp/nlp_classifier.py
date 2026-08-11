import joblib
import os
import numpy as np
from typing import Dict, Any, List
from src.email_nlp.text_preprocessing import preprocess_email_text

# A reference set of known phishing/urgency trigger words for threat explanation
THREAT_TRIGGER_WORDS = {
    "urgent", "urgently", "suspend", "suspended", "suspension", "verify", "verification",
    "secure", "security", "update", "banking", "bank", "account", "login", "signin",
    "password", "paypal", "netflix", "billing", "blocked", "block", "action", "limit",
    "limited", "funds", "pending", "unauthorized", "unusual", "consequences", "legal",
    "invoice", "claim", "reward", "win", "gift", "locked", "expire", "expired"
}

def load_nlp_model_bundle(model_path: str = "models/email_nlp_model.joblib") -> Dict[str, Any]:
    """
    Loads the trained Email NLP model bundle from disk.
    """
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Email NLP model bundle not found at {model_path}. Please run training first.")
    return joblib.load(model_path)

def predict_email_text(email_body: str, bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Classifies the text content of an email, calculates risk score,
    identifies key trigger words, and provides explanations.
    
    Args:
        email_body (str): The raw email text body.
        bundle (Dict[str, Any]): Loaded model bundle dictionary.
        
    Returns:
        Dict[str, Any]: Scan results conforming to output requirements.
    """
    model = bundle["model"]
    vectorizer = bundle["vectorizer"]
    threshold = bundle.get("optimal_threshold", 0.5)
    
    # 1. Preprocess
    preprocessed_text = preprocess_email_text(email_body)
    
    # Check if preprocessed text is empty (e.g. no words left)
    if not preprocessed_text.strip():
        # Fallback values
        return {
            "prediction": "Legitimate",
            "confidence": 1.0,
            "threat_score": 0.0,
            "threat_keywords": [],
            "email_risk_level": "Low",
            "explanation": "No significant plain text content found to analyze."
        }
        
    # 2. Vectorize
    vectorized_feat = vectorizer.transform([preprocessed_text])
    
    # 3. Predict Probability
    proba = model.predict_proba(vectorized_feat)[0]
    
    # Dynamically map class ordering (0 = Phishing, 1 = Legitimate)
    classes = list(model.classes_)
    class_0_idx = classes.index(0) if 0 in classes else 0
    class_1_idx = classes.index(1) if 1 in classes else 1
    
    prob_phishing = float(proba[class_0_idx])
    prob_legitimate = float(proba[class_1_idx])
    
    # 4. Apply Threshold split on Phishing probability
    is_phishing = (prob_phishing >= threshold)
    prediction = "Phishing" if is_phishing else "Legitimate"
    confidence = prob_phishing if is_phishing else prob_legitimate
    
    # 5. Extract Threat Keywords present in the text
    words_in_email = set(preprocessed_text.split())
    detected_threat_words = list(sorted(words_in_email.intersection(THREAT_TRIGGER_WORDS)))
    
    # 6. Determine Risk Level
    # Low: Threat score < 0.35
    # Medium: Threat score between 0.35 and 0.70
    # High: Threat score > 0.70
    if prob_phishing < 0.35:
        risk_level = "Low"
    elif prob_phishing < 0.70:
        risk_level = "Medium"
    else:
        risk_level = "High"
        
    # 7. Generate Detailed Explanation
    if is_phishing:
        if detected_threat_words:
            word_list_str = ", ".join(f"'{w}'" for w in detected_threat_words[:5])
            explanation = (
                f"Flagged as Phishing with {confidence*100:.2f}% confidence. "
                f"Detected key social engineering terms: {word_list_str}."
            )
        else:
            explanation = f"Flagged as Phishing due to high text classification probability ({prob_phishing*100:.1f}%)."
    else:
        explanation = "Classified as Legitimate (Ham). The text shows normal lexical patterns."
        
    return {
        "prediction": prediction,
        "confidence": confidence,
        "threat_score": prob_phishing,
        "threat_keywords": detected_threat_words,
        "email_risk_level": risk_level,
        "explanation": explanation
    }
