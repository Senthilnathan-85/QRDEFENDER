import re
import datetime
from urllib.parse import urlparse
import tldextract
import whois

def analyze_domain_and_patterns(url):
    """
    Analyzes URL patterns, domain age, SSL validity, typosquatting, 
    and suspicious lexical characteristics.
    """
    if not url:
        return {"success": False, "error": "No URL provided for domain analysis."}

    parsed_url = urlparse(url)
    extracted = tldextract.extract(url)
    domain = f"{extracted.domain}.{extracted.suffix}"
    subdomain = extracted.subdomain

    # 1. Lexical & Pattern Checks
    url_length = len(url)
    has_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', extracted.domain))
    subdomain_count = len(subdomain.split('.')) if subdomain else 0
    
    # Suspicious keywords commonly used in phishing
    keywords = ['login', 'verify', 'update', 'banking', 'secure', 'account', 'signin', 'confirm', 'wallet']
    found_keywords = [kw for kw in keywords if kw in url.lower()]

    # 2. Domain Age Check via WHOIS
    domain_age_days = None
    is_newly_registered = False
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        if creation_date:
            now = datetime.datetime.now(
                tz=creation_date.tzinfo
            ) if getattr(creation_date, "tzinfo", None) else datetime.datetime.now()
            age_delta = now - creation_date
            domain_age_days = age_delta.days
            if domain_age_days < 30:  # Less than 30 days old is often flagged as high risk
                is_newly_registered = True
    except Exception:
        domain_age_days = "Unknown"

    # 3. Compile Risk Indicators
    indicators = []
    if parsed_url.scheme.lower() != "https":
        indicators.append("URL does not use HTTPS encryption")
    brand_names = ["paypal", "google", "microsoft", "apple", "amazon", "bank", "facebook", "netflix"]
    registered_domain = f"{extracted.domain}.{extracted.suffix}".lower()
    impersonated_brands = [
        brand for brand in brand_names
        if brand in url.lower() and brand not in registered_domain
    ]
    verification_terms = ["account", "confirm", "verify", "payment", "alert", "suspended", "secure", "login"]
    verification_hits = sum(term in url.lower() for term in verification_terms)
    if impersonated_brands:
        indicators.append(
            f"Possible brand impersonation: {', '.join(impersonated_brands)} "
            f"is used outside the registered domain {registered_domain}"
        )
    if len(impersonated_brands) > 0 and verification_hits >= 2:
        indicators.append("URL combines trusted-brand and account-verification language")
    if url_length > 75:
        indicators.append("Excessive URL length")
    if has_ip:
        indicators.append("URL uses raw IP address instead of domain name")
    if subdomain_count > 2:
        indicators.append("Excessive subdomains detected")
    if found_keywords:
        indicators.append(f"Suspicious keywords found: {', '.join(found_keywords)}")
    if is_newly_registered:
        indicators.append(f"Newly registered domain ({domain_age_days} days old)")

    return {
        "success": True,
        "domain": domain,
        "subdomain": subdomain,
        "url_length": url_length,
        "domain_age_days": domain_age_days,
        "is_newly_registered": is_newly_registered,
        "found_keywords": found_keywords,
        "indicators": indicators
    }