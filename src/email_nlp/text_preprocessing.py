import re
from typing import List

# Standard English stopwords to maintain 100% offline functionality
STOPWORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are", "aren't", "as", "at",
    "be", "because", "been", "before", "being", "below", "between", "both", "but", "by", "can", "can't", "cannot",
    "could", "couldn't", "did", "didn't", "do", "does", "doesn't", "doing", "don't", "down", "during", "each", "few",
    "for", "from", "further", "had", "hadn't", "has", "hasn't", "have", "haven't", "having", "he", "he'd", "he'll",
    "he's", "her", "here", "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i", "i'd", "i'll",
    "i'm", "i've", "if", "in", "into", "is", "isn't", "it", "it's", "its", "itself", "let's", "me", "more", "most",
    "mustn't", "my", "myself", "no", "nor", "not", "of", "off", "on", "once", "only", "or", "other", "ought", "our",
    "ours", "ourselves", "out", "over", "own", "same", "shan't", "she", "she'd", "she'll", "she's", "should",
    "shouldn't", "so", "some", "such", "than", "that", "that's", "the", "their", "theirs", "them", "themselves",
    "then", "there", "there's", "these", "they", "they'd", "they'll", "they're", "they've", "this", "those",
    "through", "to", "too", "under", "until", "up", "very", "was", "wasn't", "we", "we'd", "we'll", "we're", "we've",
    "were", "weren't", "what", "what's", "when", "when's", "where", "where's", "which", "while", "who", "who's",
    "whom", "why", "why's", "with", "won't", "would", "wouldn't", "you", "you'd", "you'll", "you're", "you've",
    "your", "yours", "yourself", "yourselves", "please"
}

def clean_text(text: str) -> str:
    """
    Cleans email text by lowercasing and removing non-alphanumeric characters, email addresses, and URLs.
    """
    if not text:
        return ""
    # Convert to lowercase
    text = text.lower()
    
    # Strip email addresses and URLs
    text = re.sub(r"\S+@\S+", " ", text)
    text = re.sub(r"https?://\S+", " ", text)
    
    # Keep only alphabetic letters, numbers, and spaces
    text = re.sub(r"[^a-z0-9\s]", " ", text)
    
    # Normalize whitespaces
    text = re.sub(r"\s+", " ", text).strip()
    return text

def tokenize(text: str) -> List[str]:
    """
    Splits text into individual word tokens.
    """
    return text.split()

def remove_stopwords(tokens: List[str]) -> List[str]:
    """
    Removes standard English stopwords from the token list.
    """
    return [word for word in tokens if word not in STOPWORDS and len(word) > 1]

def preprocess_email_text(raw_text: str) -> str:
    """
    Applies text cleaning, tokenization, and stopword filtering to raw email text,
    returning a normalized string.
    """
    cleaned = clean_text(raw_text)
    tokens = tokenize(cleaned)
    filtered_tokens = remove_stopwords(tokens)
    return " ".join(filtered_tokens)
