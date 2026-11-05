import re
from urllib.parse import urlparse, urlunparse
import requests

def extract_and_normalize_payload(raw_data):
    """
    Extracts and normalizes the payload from decoded QR code data.
    Identifies if it's a URL, Wi-Fi config, phone number, email, or plain text.
    """
    cleaned_data = raw_data.strip()
    
    # 1. Identify Payload Type & Extract URL if present
    payload_type = "TEXT"
    target_url = None

    # Check for URL
    url_pattern = re.compile(
        r'^(?:http|ftp)s?://' # http:// or https://
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|' # domain...
        r'localhost|' # localhost
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})' # ...or ip
        r'(?:\:\d+)?(?:/[-A-Z0-9+&@#/%=~_|?$਼,!.:]*)?', re.IGNORECASE)

    # Simple check or regex match for standard URIs
    if cleaned_data.startswith("WIFI:"):
        payload_type = "WIFI"
    elif cleaned_data.startswith("MAILTO:") or "@" in cleaned_data and "." in cleaned_data.split("@")[-1] and not " " in cleaned_data:
        if cleaned_data.startswith("MAILTO:"):
            payload_type = "EMAIL"
        elif not cleaned_data.startswith("http"):
            payload_type = "EMAIL"
    elif cleaned_data.startswith("tel:"):
        payload_type = "PHONE"
    elif url_pattern.match(cleaned_data) or cleaned_data.startswith("http://") or cleaned_data.startswith("https://") or "www." in cleaned_data:
        payload_type = "URL"
        target_url = cleaned_data
        if not target_url.startswith(("http://", "https://")):
            target_url = "http://" + target_url

    # 2. Normalize URL if found
    normalized_url = None
    redirect_chain = []
    if payload_type == "URL" and target_url:
        normalized_url = normalize_url(target_url)
        # Safely resolve redirects/shortened URLs
        resolved_info = resolve_shortened_url(normalized_url)
        normalized_url = resolved_info['final_url']
        redirect_chain = resolved_info['chain']

    return {
        "success": True,
        "raw_data": raw_data,
        "payload_type": payload_type,
        "target_url": normalized_url,
        "redirect_chain": redirect_chain
    }

def normalize_url(url):
    """
    Normalizes a URL by cleaning up redundant parts, standardizing lowercase scheme/netloc.
    """
    parsed = urlparse(url)
    # Convert scheme and netloc to lowercase
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    
    # Remove default ports if present
    if scheme == 'http' and netloc.endswith(':80'):
        netloc = netloc[:-3]
    elif scheme == 'https' and netloc.endswith(':443'):
        netloc = netloc[:-4]

    normalized = urlunparse((scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    return normalized

def resolve_shortened_url(url, max_hops=5):
    """
    Safely resolves shortened URLs (like bit.ly, t.co) or redirect chains without executing scripts.
    """
    chain = [url]
    current_url = url
    
    # Common shortener domains or generic redirects tracking
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) QRDefender-Security-Bot"}
    
    try:
        for _ in range(max_hops):
            response = requests.head(current_url, headers=headers, allow_redirects=False, timeout=5)
            if 300 <= response.status_code < 400 and 'Location' in response.headers:
                next_url = response.headers['Location']
                # Handle relative redirects if any
                if next_url.startswith('/'):
                    parsed_current = urlparse(current_url)
                    next_url = f"{parsed_current.scheme}://{parsed_current.netloc}{next_url}"
                
                chain.append(next_url)
                current_url = next_url
            else:
                break
    except Exception:
        # If head request fails or times out, fallback to last working url in chain
        pass

    return {
        "final_url": current_url,
        "chain": chain
    }