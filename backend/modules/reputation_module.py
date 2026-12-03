import base64
import csv
from copy import deepcopy
import io
import os
import time
from urllib.parse import quote, urlparse

import requests


CACHE_TTL_SECONDS = 24 * 60 * 60
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_CACHE_TTL_SECONDS = 6 * 60 * 60
OPENPHISH_FAILURE_TTL_SECONDS = 5 * 60
PHISHTANK_FEED_URL = "https://data.phishtank.com/data/online-valid.csv"
PHISHTANK_CACHE_TTL_SECONDS = 24 * 60 * 60
PHISHTANK_FAILURE_TTL_SECONDS = 5 * 60
MAX_PHISHTANK_FEED_BYTES = 25_000_000
REPUTATION_CACHE = {}


def _new_feed_cache():
    return {
        "expires_at": 0.0,
        "urls": set(),
        "hosts": set(),
        "status": "Not loaded",
        "available": False,
    }


OPENPHISH_CACHE = _new_feed_cache()
PHISHTANK_CACHE = _new_feed_cache()


def check_url_reputation(url):
    """Check URL reputation using configured feeds and local heuristics."""
    if not url:
        return {"success": False, "error": "No URL provided for reputation check."}

    now = time.time()
    cached_entry = REPUTATION_CACHE.get(url)
    if cached_entry:
        cached_at, cached_result = cached_entry
        if now - cached_at < CACHE_TTL_SECONDS:
            result = dict(cached_result)
            result["engines"] = dict(cached_result["engines"])
            result["cached"] = True
            return result
        del REPUTATION_CACHE[url]

    result = query_threat_intelligence(url)
    if result.pop("cacheable", False):
        REPUTATION_CACHE[url] = (now, deepcopy(result))
    return result


def _read_virustotal_stats(attributes):
    stats = attributes.get("last_analysis_stats") or attributes.get("stats") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    return malicious, suspicious


def _normalize_feed_url(url):
    parsed = urlparse(url.strip())
    if not parsed.scheme or not parsed.hostname:
        return ""
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port:
        host = f"{host}:{port}"
    return parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=host,
        fragment="",
    ).geturl()


def _get_openphish_feed():
    now = time.time()
    if now < OPENPHISH_CACHE["expires_at"]:
        return (
            OPENPHISH_CACHE["urls"],
            OPENPHISH_CACHE["hosts"],
            OPENPHISH_CACHE["status"],
            OPENPHISH_CACHE["available"],
        )

    try:
        response = requests.get(
            OPENPHISH_FEED_URL,
            headers={"User-Agent": "QRDefender/1.0"},
            timeout=8,
        )
        if response.status_code != 200:
            raise requests.HTTPError(f"OpenPhish returned HTTP {response.status_code}")
        if len(response.content) > 5_000_000:
            raise ValueError("OpenPhish feed exceeded the 5 MB limit.")

        feed_urls = set()
        feed_hosts = set()
        for line in response.text.splitlines():
            normalized_url = _normalize_feed_url(line)
            if normalized_url:
                feed_urls.add(normalized_url)
                feed_hosts.add((urlparse(normalized_url).hostname or "").lower())

        OPENPHISH_CACHE.update({
            "expires_at": now + OPENPHISH_CACHE_TTL_SECONDS,
            "urls": feed_urls,
            "hosts": feed_hosts,
            "status": "Loaded",
            "available": True,
        })
    except (requests.RequestException, ValueError):
        OPENPHISH_CACHE.update({
            "expires_at": now + OPENPHISH_FAILURE_TTL_SECONDS,
            "urls": set(),
            "hosts": set(),
            "status": "Unavailable (network or feed error)",
            "available": False,
        })

    return (
        OPENPHISH_CACHE["urls"],
        OPENPHISH_CACHE["hosts"],
        OPENPHISH_CACHE["status"],
        OPENPHISH_CACHE["available"],
    )


def _get_phishtank_feed():
    now = time.time()
    if now < PHISHTANK_CACHE["expires_at"]:
        return (
            PHISHTANK_CACHE["urls"],
            PHISHTANK_CACHE["hosts"],
            PHISHTANK_CACHE["status"],
            PHISHTANK_CACHE["available"],
        )

    try:
        response = requests.get(
            PHISHTANK_FEED_URL,
            headers={"User-Agent": "QRDefender/1.0"},
            timeout=30,
        )
        if response.status_code != 200:
            raise requests.HTTPError(f"PhishTank returned HTTP {response.status_code}")
        if len(response.content) > MAX_PHISHTANK_FEED_BYTES:
            raise ValueError("PhishTank feed exceeded the size limit.")

        feed_urls = set()
        feed_hosts = set()
        reader = csv.DictReader(
            io.StringIO(response.content.decode("utf-8-sig", errors="replace"))
        )
        for row in reader:
            if row.get("verified", "").strip().lower() not in {"yes", "true", "1"}:
                continue
            if row.get("online", "").strip().lower() not in {"yes", "true", "1"}:
                continue
            normalized_url = _normalize_feed_url(row.get("url", ""))
            if normalized_url:
                feed_urls.add(normalized_url)
                feed_hosts.add((urlparse(normalized_url).hostname or "").lower())

        if not feed_urls:
            raise ValueError("PhishTank feed contained no verified online URLs.")
        PHISHTANK_CACHE.update({
            "expires_at": now + PHISHTANK_CACHE_TTL_SECONDS,
            "urls": feed_urls,
            "hosts": feed_hosts,
            "status": "Loaded",
            "available": True,
        })
    except (requests.RequestException, ValueError):
        PHISHTANK_CACHE.update({
            "expires_at": now + PHISHTANK_FAILURE_TTL_SECONDS,
            "urls": set(),
            "hosts": set(),
            "status": "Unavailable (network or feed error)",
            "available": False,
        })

    return (
        PHISHTANK_CACHE["urls"],
        PHISHTANK_CACHE["hosts"],
        PHISHTANK_CACHE["status"],
        PHISHTANK_CACHE["available"],
    )


def _query_virustotal(url, api_key):
    headers = {"x-apikey": api_key}
    encoded_url = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    response = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{encoded_url}",
        headers=headers,
        timeout=8,
    )

    if response.status_code == 404:
        submission = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url},
            timeout=8,
        )
        if submission.status_code not in {200, 201}:
            return f"Unavailable (HTTP {submission.status_code})", 0, 0, False

        analysis_id = submission.json().get("data", {}).get("id")
        if not analysis_id:
            return "Analysis submitted", 0, 0, False

        response = requests.get(
            "https://www.virustotal.com/api/v3/analyses/" + quote(analysis_id, safe=""),
            headers=headers,
            timeout=8,
        )
        if response.status_code not in {200, 201}:
            return f"Analysis submitted (HTTP {response.status_code})", 0, 0, False
        payload = response.json().get("data", {}).get("attributes", {})
        if payload.get("status") != "completed":
            return "Analysis pending", 0, 0, False
        malicious, suspicious = _read_virustotal_stats(payload)
    elif response.status_code in {200, 201}:
        payload = response.json().get("data", {}).get("attributes", {})
        malicious, suspicious = _read_virustotal_stats(payload)
    else:
        return f"Unavailable (HTTP {response.status_code})", 0, 0, False

    detections = malicious + suspicious
    status = (
        f"Flagged by {detections} vendors "
        f"({malicious} malicious, {suspicious} suspicious)"
        if detections
        else "Clean"
    )
    return status, malicious, suspicious, True


def _query_google_safe_browsing(url, api_key):
    response = requests.post(
        "https://safebrowsing.googleapis.com/v4/threatMatches:find",
        params={"key": api_key},
        json={
            "client": {"clientId": "qrdefender", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        },
        timeout=8,
    )
    if response.status_code != 200:
        return f"Unavailable (HTTP {response.status_code})", False, False

    matches = response.json().get("matches") or []
    return ("Malicious" if matches else "Clean"), bool(matches), True


def query_threat_intelligence(url):
    """Query configured feeds and add local heuristic indicators."""
    virustotal_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    google_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    is_malicious = False
    confirmed_malicious = False
    detections = 0
    engines = {
        "VirusTotal": "Not configured",
        "Google Safe Browsing": "Not configured",
    }
    configured_checks = []

    openphish_urls, openphish_hosts, openphish_status, openphish_available = _get_openphish_feed()
    phishtank_urls, phishtank_hosts, phishtank_status, phishtank_available = _get_phishtank_feed()
    normalized_url = _normalize_feed_url(url)
    hostname = (urlparse(normalized_url).hostname or "").lower()
    openphish_match = (
        normalized_url in openphish_urls
        or (hostname and hostname in openphish_hosts)
    )
    if openphish_match:
        engines["OpenPhish"] = "Flagged"
        is_malicious = True
        confirmed_malicious = True
        detections += 1
    elif openphish_available:
        engines["OpenPhish"] = "Clean"
    else:
        engines["OpenPhish"] = openphish_status

    phishtank_match = (
        normalized_url in phishtank_urls
        or (hostname and hostname in phishtank_hosts)
    )
    if phishtank_match:
        engines["PhishTank"] = "Flagged"
        is_malicious = True
        confirmed_malicious = True
        detections += 1
    elif phishtank_available:
        engines["PhishTank"] = "Clean"
    else:
        engines["PhishTank"] = phishtank_status

    if virustotal_key:
        try:
            status, malicious_count, suspicious_count, checked = _query_virustotal(
                url, virustotal_key
            )
            engines["VirusTotal"] = status
            is_malicious = is_malicious or malicious_count > 0
            confirmed_malicious = confirmed_malicious or malicious_count > 0
            detections += malicious_count + suspicious_count
            configured_checks.append(checked)
        except (requests.RequestException, ValueError, TypeError):
            engines["VirusTotal"] = "Unavailable (request or response error)"
            configured_checks.append(False)

    if google_key:
        try:
            status, feed_malicious, checked = _query_google_safe_browsing(url, google_key)
            engines["Google Safe Browsing"] = status
            is_malicious = is_malicious or feed_malicious
            confirmed_malicious = confirmed_malicious or feed_malicious
            detections += int(feed_malicious)
            configured_checks.append(checked)
        except (requests.RequestException, ValueError, TypeError):
            engines["Google Safe Browsing"] = "Unavailable (request or response error)"
            configured_checks.append(False)

    heuristic_flag = False
    malicious_keywords = ["secure-login", "verify-account", "update-bank", "signin-security"]
    if any(keyword in url.lower() for keyword in malicious_keywords):
        heuristic_flag = True

    parsed_url = urlparse(url.lower())
    hostname = (parsed_url.hostname or "").lower()
    path_and_query = f"{parsed_url.path}?{parsed_url.query}".lower()
    registrable_domain = ".".join(hostname.split(".")[-2:])
    brand_names = [
        "paypal", "google", "microsoft", "apple",
        "amazon", "bank", "facebook", "netflix",
    ]
    verification_terms = [
        "account", "confirm", "verify", "payment",
        "alert", "suspended", "secure", "login",
    ]
    brand_outside_domain = [
        brand for brand in brand_names
        if brand in url.lower() and brand not in registrable_domain
    ]
    verification_hits = sum(term in path_and_query for term in verification_terms)
    if brand_outside_domain and verification_hits >= 2:
        heuristic_flag = True

    if heuristic_flag:
        is_malicious = True
        engines["Heuristics"] = "Flagged by local URL patterns"
    else:
        engines["Heuristics"] = "No local indicators"

    return {
        "success": True,
        "url": url,
        "is_malicious": is_malicious,
        "confirmed_malicious": confirmed_malicious,
        "heuristic_flagged": heuristic_flag,
        "detections_count": detections,
        "engines": engines,
        "cached": False,
        "cacheable": (openphish_available or phishtank_available)
        and all(configured_checks),
    }
