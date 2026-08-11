import re
from typing import List, Tuple

def strip_html_tags(text: str) -> str:
    """
    Strips HTML tags from the email body text to get clean plain text.
    """
    if not text:
        return ""
    # Remove script and style elements
    text = re.sub(r"<(script|style).*?>.*?</\1>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    # Remove HTML tags
    text = re.sub(r"<[^>]+>", " ", text)
    # Replace HTML character entities (like &nbsp;) with space
    text = re.sub(r"&[a-z0-9#]+;", " ", text, flags=re.IGNORECASE)
    # Normalize whitespaces
    text = re.sub(r"\s+", " ", text).strip()
    return text

def extract_urls_from_text(text: str) -> List[str]:
    """
    Extracts all unique HTTP/HTTPS URLs from the email body text.
    """
    if not text:
        return []
    
    # Match standard URLs
    url_pattern = r"https?://[^\s<>\"']+"
    matches = re.findall(url_pattern, text)
    
    cleaned_urls = []
    for url in matches:
        # Strip trailing punctuation marks commonly appended at the end of URLs in text
        url_cleaned = url.rstrip(".,;!?()[]{}'")
        if url_cleaned:
            cleaned_urls.append(url_cleaned)
            
    return list(sorted(set(cleaned_urls)))

def parse_raw_email(raw_content: str) -> Tuple[str, List[str]]:
    """
    Parses raw email content, strips HTML tags, and extracts all embedded links.
    
    Returns:
        Tuple[str, List[str]]: Cleaned plain text, List of unique extracted URLs.
    """
    cleaned_text = strip_html_tags(raw_content)
    urls = extract_urls_from_text(raw_content)
    return cleaned_text, urls
