import datetime
import ipaddress
import socket
import ssl
import unicodedata
from functools import lru_cache
from urllib.parse import urlparse

from confusable_homoglyphs import confusables
import tldextract
import whois


KNOWN_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "netflix",
    "instagram",
    "linkedin",
    "dropbox",
    "ebay",
    "chase",
    "visa",
    "mastercard",
    "bankofamerica",
)
SUSPICIOUS_TLDS = frozenset({
    "buzz",
    "cam",
    "cf",
    "click",
    "country",
    "fit",
    "ga",
    "gq",
    "icu",
    "kim",
    "link",
    "live",
    "loan",
    "men",
    "ml",
    "mov",
    "online",
    "party",
    "rest",
    "sbs",
    "science",
    "shop",
    "site",
    "stream",
    "tk",
    "top",
    "work",
    "xyz",
    "zip",
})


def _normalize_label(label):
    return unicodedata.normalize("NFKC", label).casefold().replace("-", "")


def _decode_idna_label(label):
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


@lru_cache(maxsize=256)
def _latin_character_options(character):
    options = {character}
    confusable = confusables.is_confusable(
        character,
        preferred_aliases=["latin"],
    )
    options.update(
        glyph["c"].casefold()
        for match in confusable or []
        for glyph in match["homoglyphs"]
        if glyph["n"].startswith("LATIN ") and len(glyph["c"]) == 1
    )
    return frozenset(options)


def _confusable_edit_distance(label, brand):
    label_options = [
        _latin_character_options(character)
        for character in _normalize_label(label)
    ]
    distance = [
        [0] * (len(brand) + 1)
        for _ in range(len(label_options) + 1)
    ]
    for index in range(len(label_options) + 1):
        distance[index][0] = index
    for index in range(len(brand) + 1):
        distance[0][index] = index

    for left_index, options in enumerate(label_options, start=1):
        for right_index, right_character in enumerate(brand, start=1):
            substitution_cost = right_character not in options
            distance[left_index][right_index] = min(
                distance[left_index - 1][right_index] + 1,
                distance[left_index][right_index - 1] + 1,
                distance[left_index - 1][right_index - 1] + substitution_cost,
            )
            if (
                left_index > 1
                and right_index > 1
                and brand[right_index - 2] in options
                and brand[right_index - 1] in label_options[left_index - 2]
            ):
                distance[left_index][right_index] = min(
                    distance[left_index][right_index],
                    distance[left_index - 2][right_index - 2] + 1,
                )

    return distance[-1][-1]


def analyze_domain_and_patterns(url):
    """
    Analyze URL patterns, registration age, SSL, suspicious TLDs, and lookalike domains.
    """
    if not url:
        return {"success": False, "error": "No URL provided for domain analysis."}

    parsed_url = urlparse(url)
    hostname = parsed_url.hostname or ""
    if not hostname:
        return {"success": False, "error": "URL does not contain a valid hostname."}
    try:
        hostname_ascii = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return {"success": False, "error": "Unable to normalize URL hostname."}

    extracted = tldextract.extract(hostname_ascii)
    suffix = extracted.suffix.lower()
    registered_domain = (
        f"{extracted.domain}.{suffix}"
        if extracted.domain and suffix
        else hostname_ascii
    )
    domain = registered_domain
    subdomain = extracted.subdomain
    tld = suffix.rsplit(".", 1)[-1] if suffix else ""
    is_suspicious_tld = tld in SUSPICIOUS_TLDS

    try:
        ipaddress.ip_address(hostname_ascii)
        has_ip = True
    except ValueError:
        has_ip = False

    url_length = len(url)
    subdomain_count = len(subdomain.split(".")) if subdomain else 0
    keywords = [
        "login",
        "verify",
        "update",
        "banking",
        "secure",
        "account",
        "signin",
        "confirm",
        "wallet",
    ]
    found_keywords = [keyword for keyword in keywords if keyword in url.lower()]

    ssl_status = "Unknown"
    if parsed_url.scheme.lower() == "https":
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname_ascii, 443), timeout=4) as network_socket:
                with context.wrap_socket(
                    network_socket,
                    server_hostname=hostname_ascii,
                ) as secure_socket:
                    secure_socket.getpeercert()
            ssl_status = "Valid"
        except Exception:
            ssl_status = "Invalid or unverifiable"
    elif parsed_url.scheme.lower() == "http":
        ssl_status = "Not configured"

    domain_age_days = None
    is_newly_registered = False
    if not has_ip:
        try:
            whois_result = whois.whois(domain)
            creation_date = whois_result.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                now = (
                    datetime.datetime.now(tz=creation_date.tzinfo)
                    if getattr(creation_date, "tzinfo", None)
                    else datetime.datetime.now()
                )
                domain_age_days = (now - creation_date).days
                is_newly_registered = domain_age_days < 30
        except Exception:
            domain_age_days = "Unknown"
    else:
        domain_age_days = "Unknown"

    indicators = []
    if parsed_url.scheme.lower() != "https":
        indicators.append("URL does not use HTTPS encryption")
    if is_suspicious_tld:
        indicators.append(f"Top-level domain .{tld} has elevated abuse risk")
    if url_length > 75:
        indicators.append("Excessive URL length")
    if has_ip:
        indicators.append("URL uses raw IP address instead of domain name")
    if subdomain_count > 2:
        indicators.append("Excessive subdomains detected")
    if found_keywords:
        indicators.append(f"Suspicious keywords found: {', '.join(found_keywords)}")
    if ssl_status == "Invalid or unverifiable":
        indicators.append("HTTPS certificate is invalid or unverifiable")

    impersonated_brands = [
        brand
        for brand in (*KNOWN_BRANDS, "bank")
        if brand in url.lower() and brand not in registered_domain
    ]
    verification_terms = [
        "account",
        "confirm",
        "verify",
        "payment",
        "alert",
        "suspended",
        "secure",
        "login",
    ]
    verification_hits = sum(term in url.lower() for term in verification_terms)
    if impersonated_brands:
        indicators.append(
            f"Possible brand impersonation: {', '.join(impersonated_brands)} "
            f"is used outside the registered domain {registered_domain}"
        )
    if len(impersonated_brands) > 0 and verification_hits >= 2:
        indicators.append("URL combines trusted-brand and account-verification language")

    candidate_ascii_labels = (
        subdomain.split(".") if subdomain else []
    ) + ([extracted.domain] if extracted.domain else [hostname_ascii])
    candidate_labels = [_decode_idna_label(label) for label in candidate_ascii_labels]
    normalized_labels = [_normalize_label(label) for label in candidate_labels]
    homograph_matches = set()
    typosquatting_matches = set()
    for label, normalized_label in zip(candidate_labels, normalized_labels):
        if confusables.is_dangerous(label, preferred_aliases=["latin"]):
            indicators.append(
                "Domain contains Unicode characters that can be confused with Latin characters"
            )
        for brand in KNOWN_BRANDS:
            if normalized_label == brand:
                continue
            if abs(len(normalized_label) - len(brand)) > (1 if len(brand) <= 7 else 2):
                continue
            distance = _confusable_edit_distance(label, brand)
            if distance == 0:
                homograph_matches.add(brand)
                continue
            max_edits = 1 if len(brand) <= 7 else 2
            if distance <= max_edits:
                typosquatting_matches.add(brand)

    if homograph_matches:
        indicators.append(
            "Possible Unicode homograph impersonating: "
            + ", ".join(sorted(homograph_matches))
        )
    if typosquatting_matches:
        indicators.append(
            "Possible typosquatting or lookalike domain: "
            + ", ".join(sorted(typosquatting_matches))
        )

    punycode_used = any(
        label.startswith("xn--")
        for label in hostname_ascii.split(".")
    )
    if punycode_used:
        indicators.append("Domain uses internationalized/punycode labels that may represent homoglyphs")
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
        "ssl_status": ssl_status,
        "tld": tld,
        "is_suspicious_tld": is_suspicious_tld,
        "homograph_matches": sorted(homograph_matches),
        "typosquatting_matches": sorted(typosquatting_matches),
        "indicators": list(dict.fromkeys(indicators)),
    }
