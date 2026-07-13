"""
AI-Powered Real-Time Phishing Detection and Prevention Framework
Data Preprocessing: load_dataset.py

This script processes the raw PhiUSIIL Phishing URL Dataset:
1. Automatically detects the URL and target (label) columns.
2. Cleans duplicates, handles missing values, and removes malformed URLs.
3. Profiles and prints dataset statistics (shape, missing counts, duplicates, class distribution).
4. Stratifies and samples a balanced set of 50,000 URLs (25,000 Legitimate, 25,000 Phishing).
5. Saves the cleaned corpus for training and feature engineering.
"""

import os
import pandas as pd
from urllib.parse import urlparse
from typing import Tuple

# Source path for the PhiUSIIL dataset
RAW_DATASET_PATH = "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
CLEANED_DATASET_PATH = "data/raw/phishing_urls_clean.csv"


def is_valid_url(url: str) -> bool:
    """
    Validates a URL structure locally. A valid URL must be a string,
    have a scheme (http/https), and have a domain network location (netloc).

    Args:
        url (str): The URL string to validate.

    Returns:
        bool: True if valid, False otherwise.
    """
    if not isinstance(url, str):
        return False
    try:
        url_stripped = url.strip()
        # Basic check for protocol structure
        parsed = urlparse(url_stripped)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc)
    except Exception:
        return False


def detect_columns(df: pd.DataFrame) -> Tuple[str, str]:
    """
    Automatically detects the URL and target (label) columns in a DataFrame
    based on naming heuristics.

    Args:
        df (pd.DataFrame): The input DataFrame.

    Returns:
        Tuple[str, str]: Detected URL column name and target column name.

    Raises:
        ValueError: If columns cannot be auto-detected.
    """
    url_col = None
    target_col = None

    # Auto-detect URL column (case-insensitive check for 'url')
    for col in df.columns:
        col_lower = col.lower()
        if col_lower == "url":
            url_col = col
            break
        elif "url" in col_lower and not url_col:
            url_col = col

    # Auto-detect Target column (case-insensitive check for 'label', 'target', 'class')
    for col in df.columns:
        col_lower = col.lower()
        if col_lower in ("label", "target", "class"):
            target_col = col
            break
        elif any(k in col_lower for k in ("label", "target", "class")) and not target_col:
            target_col = col

    if not url_col:
        raise ValueError("Could not automatically detect the URL column in the dataset.")
    if not target_col:
        raise ValueError("Could not automatically detect the Target/Label column in the dataset.")

    return url_col, target_col


def load_and_preprocess_data(
    file_path: str = RAW_DATASET_PATH,
    sample_size_per_class: int = 25000,
    random_state: int = 42
) -> pd.DataFrame:
    """
    Loads the PhiUSIIL dataset, profiles it, cleans duplicates and malformed records,
    and draws a balanced sample.

    Args:
        file_path (str): Path to the raw PhiUSIIL CSV dataset.
        sample_size_per_class (int): Number of records to sample per class.
        random_state (int): Random seed for reproducibility.

    Returns:
        pd.DataFrame: Cleaned and balanced DataFrame with columns ['url', 'label'].
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Raw dataset file not found at: {file_path}")

    print(f"[INFO] Loading raw dataset from {file_path}...")
    df_raw = pd.read_csv(file_path)

    # 1. Profile dataset shape
    dataset_shape = df_raw.shape
    print(f"[INFO] Raw dataset shape: {dataset_shape[0]} rows, {dataset_shape[1]} columns")

    # 2. Automatically detect columns
    url_col, target_col = detect_columns(df_raw)
    print(f"[INFO] Auto-detected URL column   : '{url_col}'")
    print(f"[INFO] Auto-detected Target column: '{target_col}'")

    # 3. Clean Missing Values in URL and target columns
    missing_urls = df_raw[url_col].isna().sum()
    missing_labels = df_raw[target_col].isna().sum()
    print(f"[INFO] Missing values - URL: {missing_urls}, Target: {missing_labels}")
    
    df_clean = df_raw.dropna(subset=[url_col, target_col]).copy()

    # 4. Clean duplicates in the URL column
    duplicate_count = df_clean.duplicated(subset=[url_col]).sum()
    print(f"[INFO] Duplicate URL count: {duplicate_count}")
    df_clean = df_clean.drop_duplicates(subset=[url_col])

    # 5. Clean malformed URLs using is_valid_url helper
    print("[INFO] Filtering malformed URLs...")
    df_clean["is_valid"] = df_clean[url_col].apply(is_valid_url)
    df_clean = df_clean[df_clean["is_valid"] == True].drop(columns=["is_valid"])
    print(f"[INFO] Retained clean URL rows: {len(df_clean)}")

    # 6. Profile Class Distribution
    class_distribution = df_clean[target_col].value_counts()
    print("[INFO] Cleaned class distribution:")
    for lbl, count in class_distribution.items():
        meaning = "Legitimate (Class 1)" if lbl == 1 else "Phishing (Class 0)"
        print(f"  - {meaning}: {count} samples")

    # 7. Balanced Sampling (Reproducible seed)
    # Filter classes
    df_legit = df_clean[df_clean[target_col] == 0]
    df_phish = df_clean[df_clean[target_col] == 1]

    actual_legit_size = min(sample_size_per_class, len(df_legit))
    actual_phish_size = min(sample_size_per_class, len(df_phish))
    
    if actual_legit_size < sample_size_per_class or actual_phish_size < sample_size_per_class:
        print(f"[WARNING] Requested {sample_size_per_class} per class, but only available: "
              f"Legit: {len(df_legit)}, Phish: {len(df_phish)}. Sampling minimal class size.")
        min_size = min(actual_legit_size, actual_phish_size)
        actual_legit_size = min_size
        actual_phish_size = min_size

    print(f"[INFO] Drawing balanced sample of {actual_legit_size} per class (Total: {actual_legit_size + actual_phish_size})")
    
    df_legit_sampled = df_legit.sample(n=actual_legit_size, random_state=random_state)
    df_phish_sampled = df_phish.sample(n=actual_phish_size, random_state=random_state)

    # Combine and shuffle
    df_balanced = pd.concat([df_legit_sampled, df_phish_sampled], axis=0).reset_index(drop=True)
    df_balanced = df_balanced.sample(frac=1, random_state=random_state).reset_index(drop=True)

    # Rename columns to standard lowercase format to keep interfaces consistent
    df_final = pd.DataFrame({
        "url": df_balanced[url_col],
        "label": df_balanced[target_col]
    })

    # Save to disk
    os.makedirs(os.path.dirname(CLEANED_DATASET_PATH), exist_ok=True)
    df_final.to_csv(CLEANED_DATASET_PATH, index=False)
    print(f"[INFO] Saved cleaned balanced dataset to {CLEANED_DATASET_PATH}")

    return df_final


if __name__ == "__main__":
    load_and_preprocess_data()
