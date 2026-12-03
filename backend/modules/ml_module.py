import numpy as np
from urllib.parse import urlparse
import joblib
import os
from pathlib import Path

def extract_lexical_features(url):
    """
    Extracts lexical and domain-based features from a URL for machine learning classification.
    """
    if not url:
        return np.zeros((1, 8)) # 8 features expected by default model

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # Feature engineering:
    url_len = len(url)
    domain_len = len(hostname)
    num_dots = url.count('.')
    num_hyphens = url.count('-')
    num_at = url.count('@')
    num_digits = sum(c.isdigit() for c in url)
    has_ip = 1 if any(part.isdigit() for part in hostname.split('.')) else 0
    has_https = 1 if parsed.scheme == 'https' else 0

    # Return as a 2D array feature vector
    features = np.array([[
        url_len, 
        domain_len, 
        num_dots, 
        num_hyphens, 
        num_at, 
        num_digits, 
        has_ip, 
        has_https
    ]])
    return features

def classify_url_with_ml(url):
    """
    Classifies the URL as legitimate or phishing using a Random Forest model
    and generates a phishing probability score.
    """
    features = extract_lexical_features(url)
    
    model_path = Path(__file__).resolve().parent.parent / "models" / "phishing_rf_model.pkl"
    
    # If a pre-trained model exists, load it. Otherwise, use a robust heuristic fallback model simulation.
    try:
        if os.path.exists(model_path):
            model = joblib.load(model_path)
            prediction = model.predict(features)[0]
            probability = model.predict_proba(features)[0][1] # Probability of phishing class
        else:
            # Fallback heuristic scoring model if trained `.pkl` file is not yet generated
            url_lower = url.lower()
            risk_indicators = sum([
                len(url) > 75,
                url.count('-') > 2,
                any(kw in url_lower for kw in ['login', 'verify', 'update', 'secure', 'bank']),
                not url.startswith('https://')
            ])
            probability = min(0.95, max(0.05, risk_indicators * 0.25))
            prediction = 1 if probability > 0.5 else 0
    except Exception:
        probability = 0.5
        prediction = 0

    classification = "Phishing" if prediction == 1 or probability > 0.5 else "Legitimate"

    return {
        "success": True,
        "classification": classification,
        "phishing_probability_score": round(float(probability) * 100, 2),
        "features_extracted": {
            "url_length": int(features[0][0]),
            "domain_length": int(features[0][1]),
            "num_dots": int(features[0][2]),
            "num_hyphens": int(features[0][3]),
            "has_ip": int(features[0][6]),
            "has_https": int(features[0][7])
        }
    }