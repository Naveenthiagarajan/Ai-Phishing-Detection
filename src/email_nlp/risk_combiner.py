from typing import Dict, Any, List

def combine_email_and_url_risks(
    text_result: Dict[str, Any],
    url_reports: List[Dict[str, Any]],
    weight_text: float = 0.4,
    weight_url: float = 0.6,
    combined_threshold: float = 0.5
) -> Dict[str, Any]:
    """
    Combines email text NLP threat score and embedded URL scan threat scores
    using a weighted risk formula.
    
    Formula:
      If URLs are present:
        score = (weight_text * text_score) + (weight_url * max_url_score)
      If no URLs are present:
        score = text_score
    """
    text_score = text_result["threat_score"]
    
    if url_reports:
        # Get the maximum phishing probability from all extracted URLs
        max_url_score = max(report["prob_phishing"] for report in url_reports)
        combined_score = (weight_text * text_score) + (weight_url * max_url_score)
    else:
        max_url_score = 0.0
        combined_score = text_score
        
    # Apply combined decision threshold
    is_phishing = (combined_score >= combined_threshold)
    final_prediction = "Phishing" if is_phishing else "Legitimate"
    confidence = combined_score if is_phishing else (1.0 - combined_score)
    
    # Determine overall risk level
    if combined_score < 0.35:
        risk_level = "Low"
    elif combined_score < 0.70:
        risk_level = "Medium"
    else:
        risk_level = "High"
        
    # Generate unified explanation
    extracted_urls_list = [report.get("url") for report in url_reports]
    
    if is_phishing:
        if url_reports and max_url_score >= 0.5:
            dangerous_url = next(r["url"] for r in url_reports if r["prob_phishing"] == max_url_score)
            explanation = (
                f"Flagged as Phishing. Highly suspicious URL detected: '{dangerous_url}' "
                f"(URL Phish Prob: {max_url_score*100:.1f}%). Email text threat: {text_score*100:.1f}%."
            )
        else:
            explanation = (
                f"Flagged as Phishing due to social engineering language and urgency keywords "
                f"(Text threat: {text_score*100:.1f}%)."
            )
    else:
        explanation = "Classified as Legitimate. No significant text or URL threats detected."
        
    # Threat keywords from text classification
    threat_keywords = text_result.get("threat_keywords", [])
    
    return {
        "prediction": final_prediction,
        "confidence": confidence,
        "threat_score": combined_score,
        "extracted_urls": extracted_urls_list,
        "email_risk_level": risk_level,
        "threat_keywords": threat_keywords,
        "explanation": explanation,
        "details": {
            "text_classification": text_result,
            "url_classification": url_reports
        }
    }
