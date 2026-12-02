import math
from collections.abc import Mapping
from typing import Any


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_percentage(value: Any) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0

    try:
        percentage = float(value)
    except (TypeError, ValueError):
        return 0.0

    if not math.isfinite(percentage):
        return 0.0

    return min(100.0, max(0.0, percentage))


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "y", "1", "malicious"}
    return False


def _as_count(value: Any) -> int:
    try:
        count = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return max(0, count)


def assess_risk(
    reputation_res: Any,
    domain_analysis_res: Any,
    ml_res: Any,
) -> dict[str, Any]:
    """
    Combines threat intelligence, ML probability, and domain heuristic analysis
    to compute a final risk score (0-100) and classification (Safe, Suspicious, Malicious).
    """
    reputation_res = _as_mapping(reputation_res)
    domain_analysis_res = _as_mapping(domain_analysis_res)
    ml_res = _as_mapping(ml_res)

    score = 0.0
    reasons = []
    recommendations = []

    # 1. Evaluate Threat Intelligence (Reputation)
    is_malicious = _as_bool(reputation_res.get("is_malicious"))
    detection_count = _as_count(reputation_res.get("detections_count", 0))
    if is_malicious:
        score += 50.0
        reasons.append("Flagged as malicious by threat intelligence feeds.")
    elif detection_count > 0:
        score += min(15.0, detection_count * 3.0)
        reasons.append(
            f"Threat intelligence reported {detection_count} suspicious detection(s)."
        )

    # 2. Evaluate Machine Learning Probability
    ml_prob = _as_percentage(ml_res.get("phishing_probability_score", 0.0))
    # Contribute up to 30 points based on ML probability
    score += (ml_prob * 0.30)
    if ml_prob > 50:
        reasons.append(f"High phishing probability score ({ml_prob}%) detected by ML classifier.")

    # 3. Evaluate Domain Heuristics & Pattern Indicators
    raw_domain_indicators = domain_analysis_res.get("indicators", [])
    domain_indicators = (
        [str(indicator) for indicator in raw_domain_indicators]
        if isinstance(raw_domain_indicators, (list, tuple, set))
        else []
    )
    if domain_indicators:
        score += min(20.0, len(domain_indicators) * 5.0)
        reasons.extend(domain_indicators)

    # Cap final risk score between 0 and 100
    final_risk_score = round(min(100.0, max(0.0, score)), 2)

    # 4. Classify based on score thresholds
    if is_malicious or final_risk_score >= 65:
        classification = "Malicious"
        recommendations = [
            "Do not enter any credentials, personal details, or financial info.",
            "Close the browser tab immediately.",
            "Report this QR code if found in a public or professional environment."
        ]
    elif final_risk_score >= 25:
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