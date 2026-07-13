"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
Utility Helper Functions

This module provides common utility functions used across data preprocessing,
feature extraction, and model evaluation stages.
"""

import os
import math
from typing import List

def ensure_directories(dirs: List[str]) -> None:
    """
    Ensures that a list of directories exist. If they do not exist, they are created.

    Args:
        dirs (List[str]): List of absolute or relative directory paths.
    
    Returns:
        None
    """
    for directory in dirs:
        if not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)
            print(f"[INFO] Created directory: {directory}")


def calculate_entropy(text: str) -> float:
    """
    Calculates the Shannon Entropy of a string.
    Entropy measures the randomness of characters in the string. Attackers often use
    randomly generated or obfuscated domains/subdomains, which results in higher entropy.

    Args:
        text (str): The input string (e.g., URL or domain) to evaluate.

    Returns:
        float: Calculated Shannon entropy value.
    """
    if not text:
        return 0.0

    # Count character frequencies
    char_counts = {}
    for char in text:
        char_counts[char] = char_counts.get(char, 0) + 1

    total_len = len(text)
    entropy = 0.0

    # Compute Shannon entropy formula: -Sum(p(x) * log2(p(x)))
    for count in char_counts.values():
        p_x = count / total_len
        entropy -= p_x * math.log2(p_x)

    return round(entropy, 4)
