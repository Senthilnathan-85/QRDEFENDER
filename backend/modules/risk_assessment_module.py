import math
from collections.abc import Mapping
from typing import Any


THREAT_INTELLIGENCE_WEIGHT = 0.40
ML_WEIGHT = 0.35
HEURISTICS_WEIGHT = 0.25
INDICATOR_SCORE = 20.0
DETECTION_SCORE = 20.0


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


def _classification_for_score(score: float, confirmed_malicious: bool) -> str:
    if confirmed_malicious or score >= 71:
        return "Malicious"
    if score >= 31:
        return "Suspicious"
    return "Safe"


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

    reasons = []
    recommendations = []

    confirmed_malicious = _as_bool(
        reputation_res.get(
            "confirmed_malicious",
            reputation_res.get("is_malicious"),
        )
    )
    detection_count = _as_count(reputation_res.get("detections_count", 0))
    threat_intelligence_score = (
        100.0
        if confirmed_malicious
        else min(100.0, detection_count * DETECTION_SCORE)
    )
    if confirmed_malicious:
        reasons.append("Confirmed malicious match in a threat-intelligence feed.")
    elif detection_count > 0:
        reasons.append(
            f"Threat intelligence reported {detection_count} suspicious detection(s)."
        )

    ml_prob = _as_percentage(ml_res.get("phishing_probability_score", 0.0))
    if ml_prob > 50:
        reasons.append(f"High phishing probability score ({ml_prob}%) detected by ML classifier.")

    raw_domain_indicators = domain_analysis_res.get("indicators", [])
    domain_indicators = (
        list(dict.fromkeys(str(indicator) for indicator in raw_domain_indicators))
        if isinstance(raw_domain_indicators, (list, tuple, set))
        else []
    )
    heuristic_flagged = _as_bool(reputation_res.get("heuristic_flagged"))
    if heuristic_flagged:
        domain_indicators.append("URL matched a local phishing-pattern heuristic.")
    heuristics_score = min(100.0, len(domain_indicators) * INDICATOR_SCORE)
    reasons.extend(domain_indicators)

    final_risk_score = round(
        threat_intelligence_score * THREAT_INTELLIGENCE_WEIGHT
        + ml_prob * ML_WEIGHT
        + heuristics_score * HEURISTICS_WEIGHT,
        2,
    )

    classification = _classification_for_score(
        final_risk_score,
        confirmed_malicious,
    )
    if classification == "Malicious":
        recommendations = [
            "Do not enter any credentials, personal details, or financial info.",
            "Close the browser tab immediately.",
            "Report this QR code if found in a public or professional environment."
        ]
    elif classification == "Suspicious":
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

    contextual_recommendations = []
    domain_age_days = domain_analysis_res.get("domain_age_days")
    newly_registered = _as_bool(domain_analysis_res.get("is_newly_registered"))
    if (
        isinstance(domain_age_days, (int, float))
        and not isinstance(domain_age_days, bool)
        and math.isfinite(domain_age_days)
        and 0 <= domain_age_days < 30
    ):
        newly_registered = True
        contextual_recommendations.append(
            f"This domain is only {int(domain_age_days)} days old. Verify it through "
            "an official source before sharing sensitive information."
        )
    elif newly_registered:
        contextual_recommendations.append(
            "This domain appears newly registered. Verify it through an official "
            "source before sharing sensitive information."
        )

    ssl_status = domain_analysis_res.get("ssl_status")
    if ssl_status == "Invalid or unverifiable":
        contextual_recommendations.append(
            "The HTTPS certificate is invalid or could not be verified. Do not enter "
            "passwords or payment details on this site."
        )
    elif ssl_status == "Not configured":
        contextual_recommendations.append(
            "This site does not use HTTPS. Avoid submitting sensitive information."
        )

    if domain_analysis_res.get("is_suspicious_tld"):
        tld = domain_analysis_res.get("tld")
        suffix_text = f".{tld}" if tld else "This"
        contextual_recommendations.append(
            f"The {suffix_text} domain suffix has elevated abuse risk. Confirm the "
            "site through an independent, trusted source."
        )

    lookalike_matches = set()
    for key in ("typosquatting_matches", "homograph_matches"):
        matches = domain_analysis_res.get(key, [])
        if isinstance(matches, (list, tuple, set)):
            lookalike_matches.update(str(brand) for brand in matches)
    if lookalike_matches:
        brands = ", ".join(sorted(lookalike_matches))
        contextual_recommendations.append(
            f"The domain may imitate or visually resemble {brands}. Open the "
            "organization's known official website directly instead of following this link."
        )

    if any("punycode" in indicator.lower() for indicator in domain_indicators):
        contextual_recommendations.append(
            "This domain uses punycode characters that may resemble another brand. "
            "Check the hostname carefully before proceeding."
        )

    recommendations = list(dict.fromkeys(contextual_recommendations + recommendations))

    return {
        "success": True,
        "risk_score": final_risk_score,
        "classification": classification,
        "reasons": reasons if reasons else ["No suspicious indicators detected."],
        "recommendations": recommendations,
        "score_breakdown": {
            "threat_intelligence": round(threat_intelligence_score, 2),
            "ml_probability": round(ml_prob, 2),
            "heuristics": round(heuristics_score, 2),
            "weights": {
                "threat_intelligence": THREAT_INTELLIGENCE_WEIGHT,
                "ml_probability": ML_WEIGHT,
                "heuristics": HEURISTICS_WEIGHT,
            },
        },
    }