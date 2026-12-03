import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np

from modules.domain_constants import SUSPICIOUS_TLDS


FEATURE_NAMES = (
    "url_length",
    "domain_length",
    "num_dots",
    "num_hyphens",
    "num_at",
    "num_digits",
    "has_ip",
    "has_https",
    "path_length",
    "query_length",
    "fragment_length",
    "subdomain_count",
    "num_underscores",
    "num_percent",
    "num_question_marks",
    "num_equals",
    "num_ampersands",
    "num_slashes",
    "num_colons",
    "is_ip_literal",
    "digit_ratio",
    "non_ascii_count",
    "has_nonstandard_port",
    "has_user_info",
    "has_punycode",
    "has_suspicious_tld",
    "is_url_shortener",
    "sensitive_keyword_count",
    "brand_keyword_count",
    "has_executable_path_extension",
)
FEATURE_COUNT = len(FEATURE_NAMES)
LEGACY_FEATURE_COUNT = 8
MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishing_rf_model.pkl"

URL_SHORTENERS = (
    "bit.ly",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "t.co",
    "tinyurl.com",
    "tr.im",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
)
SENSITIVE_KEYWORDS = (
    "account",
    "bank",
    "confirm",
    "credential",
    "login",
    "password",
    "payment",
    "recover",
    "secure",
    "signin",
    "update",
    "validate",
    "verify",
    "wallet",
)
BRAND_KEYWORDS = (
    "amazon",
    "apple",
    "bankofamerica",
    "chase",
    "dropbox",
    "ebay",
    "facebook",
    "google",
    "instagram",
    "linkedin",
    "mastercard",
    "microsoft",
    "netflix",
    "paypal",
    "visa",
)
EXECUTABLE_EXTENSIONS = (
    ".apk",
    ".bat",
    ".cmd",
    ".exe",
    ".jar",
    ".msi",
    ".ps1",
    ".scr",
)


def extract_lexical_features(url):
    """Return a fixed 30-value URL feature vector used by training and inference."""
    if not url:
        return np.zeros((1, FEATURE_COUNT), dtype=np.float64)

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    url_lower = url.lower()
    hostname_lower = hostname.lower().rstrip(".")
    try:
        hostname_ascii = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        hostname_ascii = hostname_lower

    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip_literal = 1
    except ValueError:
        is_ip_literal = 0

    try:
        port = parsed.port
    except ValueError:
        port = None
    expected_port = {"http": 80, "https": 443}.get(parsed.scheme.lower())
    has_nonstandard_port = int(port is not None and port != expected_port)

    hostname_labels = hostname_ascii.split(".") if hostname_ascii else []
    tld = hostname_labels[-1] if hostname_labels else ""
    url_path = parsed.path.lower()
    sensitive_keyword_count = sum(
        keyword in url_lower
        for keyword in SENSITIVE_KEYWORDS
    )
    brand_keyword_count = sum(
        keyword in f"{hostname_lower}{url_path}"
        for keyword in BRAND_KEYWORDS
    )
    is_url_shortener = int(
        any(
            hostname_lower == shortener or hostname_lower.endswith(f".{shortener}")
            for shortener in URL_SHORTENERS
        )
    )

    legacy_has_ip = int(any(part.isdigit() for part in hostname.split(".")))
    digit_count = sum(character.isdigit() for character in url)
    features = [
        len(url),
        len(hostname),
        url.count("."),
        url.count("-"),
        url.count("@"),
        digit_count,
        legacy_has_ip,
        int(parsed.scheme.lower() == "https"),
        len(parsed.path),
        len(parsed.query),
        len(parsed.fragment),
        max(0, len(hostname_labels) - 2),
        url.count("_"),
        url.count("%"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("/"),
        url.count(":"),
        is_ip_literal,
        digit_count / len(url),
        sum(not character.isascii() for character in url),
        has_nonstandard_port,
        int(parsed.username is not None or parsed.password is not None),
        int(any(label.startswith("xn--") for label in hostname_ascii.split("."))),
        int(tld in SUSPICIOUS_TLDS),
        is_url_shortener,
        sensitive_keyword_count,
        brand_keyword_count,
        int(url_path.endswith(EXECUTABLE_EXTENSIONS)),
    ]
    return np.asarray([features], dtype=np.float64)


def _features_as_dict(features):
    return {
        name: round(float(value), 4) if name == "digit_ratio" else int(value)
        for name, value in zip(FEATURE_NAMES, features[0])
    }


def _heuristic_probability(features):
    feature_values = dict(zip(FEATURE_NAMES, features[0]))
    risk_signals = sum((
        feature_values["url_length"] > 75,
        feature_values["has_ip"] == 1,
        feature_values["is_ip_literal"] == 1,
        feature_values["has_https"] == 0,
        feature_values["has_nonstandard_port"] == 1,
        feature_values["has_user_info"] == 1,
        feature_values["has_punycode"] == 1,
        feature_values["has_suspicious_tld"] == 1,
        feature_values["is_url_shortener"] == 1,
        feature_values["sensitive_keyword_count"] > 0,
        feature_values["brand_keyword_count"] > 0,
        feature_values["has_executable_path_extension"] == 1,
    ))
    return min(0.95, max(0.05, risk_signals * 0.12))


def classify_url_with_ml(url):
    """
    Classify a URL using the trained feature schema or an explicit heuristic fallback.
    """
    features = extract_lexical_features(url)
    features_extracted = _features_as_dict(features)

    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        model_feature_count = getattr(model, "n_features_in_", None)
        if model_feature_count == FEATURE_COUNT:
            model_features = features
            model_source = "trained_30_feature_model"
            warning = None
        elif model_feature_count == LEGACY_FEATURE_COUNT:
            model_features = features[:, :LEGACY_FEATURE_COUNT]
            model_source = "legacy_8_feature_model"
            warning = (
                "The saved model uses 8 features. Retrain it with "
                "backend\\train_model.py to use all 30 features."
            )
        else:
            return {
                "success": False,
                "error": (
                    "Saved model feature schema is incompatible: expected "
                    f"{FEATURE_COUNT} or {LEGACY_FEATURE_COUNT} features, "
                    f"found {model_feature_count}."
                ),
                "feature_count": FEATURE_COUNT,
                "features_extracted": features_extracted,
            }

        prediction = model.predict(model_features)[0]
        classes = list(model.classes_)
        phishing_class_index = classes.index(1)
        probability = model.predict_proba(model_features)[0][phishing_class_index]
        model_feature_count = int(model_feature_count)
    else:
        probability = _heuristic_probability(features)
        prediction = int(probability > 0.5)
        model_feature_count = None
        model_source = "heuristic_fallback"
        warning = "No trained model is installed; using the URL-feature heuristic."

    classification = "Phishing" if prediction == 1 or probability > 0.5 else "Legitimate"
    result = {
        "success": True,
        "classification": classification,
        "phishing_probability_score": round(float(probability) * 100, 2),
        "feature_count": FEATURE_COUNT,
        "model_feature_count": model_feature_count,
        "model_source": model_source,
        "features_extracted": features_extracted,
    }
    if warning:
        result["warning"] = warning
    return result
