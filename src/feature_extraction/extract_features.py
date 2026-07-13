"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
Feature Engineering: extract_features.py

This module contains the local feature extraction pipeline. It implements functions
to parse raw URL strings into 16 lexical, structural, and semantic indicators,
explaining the security significance of each feature.
"""

import re
import math
import pandas as pd
import tldextract
from urllib.parse import urlparse
from typing import Dict, Any, List
from src.utils.helpers import calculate_entropy

# Suspicious keywords frequently used in phishing URLs to create urgency or trust
SUSPICIOUS_KEYWORDS = [
    "login", "secure", "update", "banking", "wp-admin", "signin", "verify",
    "webscr", "account", "admin", "ebayisapi", "confirm", "live", "office365",
    "outlook", "paypal", "service", "support", "validation", "recover"
]

# Regex pattern to match IPv4 addresses in the domain/netloc portion
IP_RE_PATTERN = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"


def has_ip_address(domain: str) -> int:
    """
    Feature 1: Presence of IP Address in Domain.
    - Why it matters: Legitimate sites register mnemonic domain names.
    - Attacker abuse: Phishing attacks use raw IP hosts to bypass domain
      registration checks, avoid WHOIS tracing, or set up fast campaign redirects.
    """
    if re.search(IP_RE_PATTERN, domain):
        return 1
    return 0


def get_url_length(url: str) -> int:
    """
    Feature 2: URL Length.
    - Why it matters: Legitimate URLs are usually relatively short and direct.
    - Attacker abuse: Attackers construct long URLs to hide the actual landing
      domain from the address bar, embedding long subdomains or decoy brands.
    """
    return len(url)


def get_dot_count(url: str) -> int:
    """
    Feature 3: Number of Dots.
    - Why it matters: Legitimate domains typically have only 2 or 3 dots.
    - Attacker abuse: Attackers use dots to structure deep subdomains, spoofing
      brands (e.g. www.paypal.com.verify.account.phishingsite.com).
    """
    return url.count(".")


def get_hyphen_count(url: str) -> int:
    """
    Feature 4: Number of Hyphens.
    - Why it matters: Hyphens are rarely used in authentic high-traffic domains.
    - Attacker abuse: Attackers use hyphens to stitch decoy words and target brands
      together (e.g. secure-login-bankofamerica.com).
    """
    return url.count("-")


def get_slash_count(url: str) -> int:
    """
    Feature 5: Number of Slashes.
    - Why it matters: Slashes represent directory depth.
    - Attacker abuse: Phishing landing pages hosted on hijacked domains are often
      deeply nested within multiple subdirectories to avoid detection by site admins.
    """
    return url.count("/")


def get_digit_count(url: str) -> int:
    """
    Feature 6: Number of Digits.
    - Why it matters: Standard legitimate URLs rarely contain long strings of numbers.
    - Attacker abuse: Attackers include random numbers, victim tracking IDs, or timestamps
      to bypass automated scanners or track click-through rates.
    """
    return sum(1 for char in url if char.isdigit())


def get_special_char_count(url: str) -> int:
    """
    Feature 7: Number of Special Characters.
    - Why it matters: Query parameters and delimiters (like ?, =, &, _, %).
    - Attacker abuse: Phishing sites use query parameters to forward victim credentials
      or tracking tokens to the backend harvesting script.
    """
    special_chars = "?=&_%"
    return sum(1 for char in url if char in special_chars)


def has_at_symbol(url: str) -> int:
    """
    Feature 8: Presence of '@' Symbol.
    - Why it matters: The '@' character denotes credentials in a standard URL.
    - Attacker abuse: Browsers ignore all characters preceding the '@' symbol.
      Attackers use this to fake trust (e.g., www.google.com@phishingsite.com).
    """
    return 1 if "@" in url else 0


def has_https(scheme: str) -> int:
    """
    Feature 9: Presence of HTTPS.
    - Why it matters: HTTPS provides secure, encrypted web communication.
    - Attacker abuse: Phishing websites operating over unsecured HTTP or adopting
      free SSL certificates can be identified lexically when correlated with other features.
    """
    return 1 if scheme.lower() == "https" else 0


def get_subdomain_count(subdomain: str) -> int:
    """
    Feature 10: Number of Subdomains.
    - Why it matters: Legitimate sites use one or two subdomains.
    - Attacker abuse: Attackers prepend nested subdomains to spoof reputable brands.
    """
    if not subdomain:
        return 0
    parts = subdomain.split(".")
    parts = [p for p in parts if p and p != "www"]
    return len(parts)


def get_suspicious_keywords_count(url: str) -> int:
    """
    Feature 11: Suspicious Keywords Count.
    - Why it matters: Phishing URLs create false urgency or trust.
    - Attacker abuse: Ingress links containing keywords like 'login' or 'verify'
      bait victims into credential entry screens.
    """
    url_lower = url.lower()
    return sum(1 for word in SUSPICIOUS_KEYWORDS if word in url_lower)


def get_url_entropy(url: str) -> float:
    """
    Feature 12: URL Shannon Entropy.
    - Why it matters: Natural strings show structural regularities and low entropy.
    - Attacker abuse: Obfuscated URLs, tracking parameters, and DGA subdomains
      exhibit highly random character distributions, yielding high entropy.
    """
    return calculate_entropy(url)


def get_domain_length(domain: str) -> int:
    """
    Feature 13: Domain Name Length.
    - Why it matters: Normal domains are short and memorable.
    - Attacker abuse: Phishing domains are often long due to typosquatting or brand-jacking
      (e.g., login-verification-paypal-portal.com).
    """
    return len(domain)


def get_tld_category(tld: str) -> str:
    """
    Feature 14: Top-Level Domain (TLD).
    - Why it matters: Represents the suffix category of the domain.
    - Attacker abuse: Phishing campaigns utilize cheap or free TLDs (like .xyz, .tk)
      to spin up disposable web assets.
    """
    return tld if tld else "unknown"


def get_path_length(path: str) -> int:
    """
    Feature 15: Path Length.
    - Why it matters: Standard homepages have very short paths (e.g., '/').
    - Attacker abuse: Attackers hide credentials collecting pages inside deep, long paths.
    """
    return len(path) if path else 0


def get_query_length(query: str) -> int:
    """
    Feature 16: Query Parameter Length.
    - Why it matters: Standard domains do not have long parameter queries.
    - Attacker abuse: Harvester scripts receive tracking codes and encrypted victim emails
      via long query strings.
    """
    return len(query) if query else 0


def normalize_url(url: str) -> str:
    """
    Normalizes a URL by stripping the 'www.' prefix from the domain name,
    and stripping trailing slashes on root paths (e.g. '/' -> '').
    This eliminates dataset biases and ensures equivalent URLs produce identical
    feature vectors.
    """
    url_clean = url.strip()
    try:
        parsed = urlparse(url_clean)
        netloc = parsed.netloc if parsed.netloc else parsed.path.split("/")[0]
        
        # If the hostname begins with www., strip it
        if netloc.lower().startswith("www."):
            netloc = netloc[4:]
            
        scheme = parsed.scheme if parsed.scheme else "http"
        path = parsed.path
        if path == "/":
            path = ""
            
        query = parsed.query
        fragment = parsed.fragment
        
        # Reconstruct URL without the www. prefix or trailing slash
        if not parsed.scheme and parsed.path:
            parts = parsed.path.split("/")
            if parts[0].lower().startswith("www."):
                parts[0] = parts[0][4:]
            if len(parts) > 1 and parts[-1] == "":
                parts = parts[:-1]
            reconstructed = "/".join(parts)
            if query:
                reconstructed += "?" + query
            return reconstructed

        reconstructed = f"{scheme}://{netloc}{path}"
        if query:
            reconstructed += f"?{query}"
        if fragment:
            reconstructed += f"#{fragment}"
        return reconstructed
    except Exception:
        return url_clean


def extract_features(url: str) -> Dict[str, Any]:
    """
    Extracts all 16 local lexical, structural, and semantic features from a raw URL.

    Args:
        url (str): The raw URL string.

    Returns:
        Dict[str, Any]: A dictionary containing the feature names and extracted values.
    """
    # Normalize the URL first to strip www. bias
    url_normalized = normalize_url(url)
    
    # Parse URL components using standard urlparse
    parsed_url = urlparse(url_normalized)
    scheme = parsed_url.scheme
    netloc = parsed_url.netloc if parsed_url.netloc else parsed_url.path.split("/")[0]
    path = parsed_url.path
    query = parsed_url.query

    # Extract domain components using tldextract
    extracted = tldextract.extract(url_normalized)
    subdomain = extracted.subdomain
    domain = extracted.domain
    tld = extracted.suffix

    # Compile the feature dictionary (TLD is kept as string; encoded in pipeline)
    features = {
        "url_length": get_url_length(url_normalized),
        "domain_length": get_domain_length(domain),
        "dot_count": get_dot_count(url_normalized),
        "hyphen_count": get_hyphen_count(url_normalized),
        "slash_count": get_slash_count(url_normalized),
        "digit_count": get_digit_count(url_normalized),
        "special_char_count": get_special_char_count(url_normalized),
        "having_at": has_at_symbol(url_normalized),
        "having_https": has_https(scheme),
        "having_ip": has_ip_address(netloc),
        "subdomain_count": get_subdomain_count(subdomain),
        "suspicious_keywords_count": get_suspicious_keywords_count(url_normalized),
        "url_entropy": get_url_entropy(url_normalized),
        "path_length": get_path_length(path),
        "query_length": get_query_length(query),
        "tld": get_tld_category(tld)
    }
    
    return features


def batch_extract_features(urls: List[str]) -> pd.DataFrame:
    """
    Batch extracts features for a list of URLs and returns a pandas DataFrame.

    Args:
        urls (List[str]): List of URL strings.

    Returns:
        pd.DataFrame: DataFrame containing features for all URLs.
    """
    feature_list = []
    for url in urls:
        feature_list.append(extract_features(url))
    return pd.DataFrame(feature_list)
