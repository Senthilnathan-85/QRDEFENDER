def assess_risk(reputation_res, domain_analysis_res, ml_res):
    """
    Combines threat intelligence, ML probability, and domain heuristic analysis
    to compute a final risk score (0-100) and classification (Safe, Suspicious, Malicious).
    """
    score = 0.0
    reasons = []
    recommendations = []

    # 1. Evaluate Threat Intelligence (Reputation)
    if reputation_res.get('is_malicious'):
        score += 50.0
        reasons.append("Flagged as malicious by threat intelligence feeds.")
    
    # 2. Evaluate Machine Learning Probability
    ml_prob = ml_res.get('phishing_probability_score', 0.0)
    # Contribute up to 30 points based on ML probability
    score += (ml_prob * 0.30)
    if ml_prob > 50:
        reasons.append(f"High phishing probability score ({ml_prob}%) detected by ML classifier.")

    # 3. Evaluate Domain Heuristics & Pattern Indicators
    domain_indicators = domain_analysis_res.get('indicators', [])
    if domain_indicators:
        score += min(20.0, len(domain_indicators) * 5.0)
        reasons.extend(domain_indicators)

    # Cap final risk score between 0 and 100
    final_risk_score = round(min(100.0, max(0.0, score)), 2)

    # 4. Classify based on score thresholds
    if final_risk_score >= 70:
        classification = "Malicious"
        recommendations = [
            "Do not enter any credentials, personal details, or financial info.",
            "Close the browser tab immediately.",
            "Report this QR code if found in a public or professional environment."
        ]
    elif final_risk_score >= 40:
        classification = "Suspicious"
        recommendations = [
            "Proceed with extreme caution.",
            "Verify the authenticity of the source before interacting with the link.",
            "Check the URL spelling carefully for typosquatting."
        ]
    else:
        classification = "Safe"
        recommendations = [
            "No immediate security threats detected.",
            "Standard web browsing safety practices still apply."
        ]

    return {
        "success": True,
        "risk_score": final_risk_score,
        "classification": classification,
        "reasons": reasons if reasons else ["No suspicious indicators detected."],
        "recommendations": recommendations
    }