# Project Explanation & Viva Preparation Guide

This document provides a comprehensive breakdown of the project architecture, files, and functions, followed by flow diagrams and a sample Q&A to prepare for academic viva-voce examinations.

---

## 1. Directory Structure Explanation

The framework is structured to keep data engineering, modeling, inference, and endpoints decoupled (SOLID principles):

- `data/`: Data Lifecycle directory.
  - `raw/`: Stores the raw dataset (`PhiUSIIL_Phishing_URL_Dataset.csv`) and the cleaned balanced URL list (`phishing_urls_clean.csv`).
  - `processed/`: Stores the extracted features (`features.csv`).
- `src/`: Core framework package.
  - `preprocessing/`: Preprocessing pipelines.
    - `load_dataset.py`: Automatic column detection, duplicate cleaning, malformed filter, and balanced sampling.
  - `feature_extraction/`: Extractors.
    - `extract_features.py`: Extracts 16 local lexical/structural features from raw URL strings, normalizing the `www.` prefix and trailing root slashes.
  - `model/`: Inference modules.
    - `pipeline.py`: Unified, reusable prediction function combining TLD encoding, optimal threshold matching on Class 0, and SHAP calculations.
  - `utils/`: Reusable helpers.
    - `helpers.py`: Directory creator and Shannon Entropy calculators.
  - `email_nlp/`, `browser_extension/`, `dashboard/`, `threat_intel/`: Documented interface placeholders outlining the future modular architecture of the framework.
- `models/`: Stores the saved deployment bundle (`phishing_model.joblib`).
- `outputs/`: Stores performance evaluations (ROC Curve, PR Curve, Confusion Matrix, Feature Importance, Generalization Report).
- `tests/`: Automated unit tests (`test_framework.py`).
- `train.py`: Comparative model tuner, data augmentor, and evaluator.
- `predict.py`: User-facing interactive CLI with explainability values.
- `app.py`: FastAPI server exposing the core classification API.

---

## 2. File and Function Breakdown

### A. Preprocessing: `src/preprocessing/load_dataset.py`
- `is_valid_url(url: str) -> bool`: Checks if the URL structure contains a scheme and netloc.
- `detect_columns(df: pd.DataFrame) -> Tuple[str, str]`: Automatically scans column names for matches containing "url" and target/label words.
- `load_and_preprocess_data(...) -> pd.DataFrame`: Profiles the dataset, cleans missing/duplicate rows, filters invalid URLs, samples a balanced subset of 50,000 samples, and standardizes column names.

### B. Feature Engineering: `src/feature_extraction/extract_features.py`
- `normalize_url(url: str) -> str`: Normalizes the URL by removing the `www.` prefix and trailing slashes on root domains. This ensures equivalent URLs (e.g. `https://amazon.com/` and `https://amazon.com`) yield identical feature vectors.
- `extract_features(url: str) -> Dict[str, Any]`: The main extraction function. Normalizes the URL and parses it into 16 local features.

### C. Inference Core: `src/model/pipeline.py`
- `load_model_bundle(model_path: str) -> dict`: Standardized loader for joblib assets.
- `predict_url(url: str, bundle: dict) -> dict`: Reorders features, resolves TLD mapping, extracts the probability of **Phishing (Class 0)**, evaluates it against `optimal_threshold`, and computes SHAP contributions specifically for Class 0.

### D. Model Comparison & Training: `train.py`
- **Dynamic Data Augmentation**: Generates subdomain, path, and query parameter variants of Legitimate training URLs. This breaks the homepage-only bias present in the benign dataset.
- Trains and evaluates four classifiers: Logistic Regression, Decision Tree, Random Forest, and XGBoost.
- `find_optimal_threshold(y_true, y_prob) -> float`: Scans thresholds and returns the probability split that maximizes the Matthews Correlation Coefficient (MCC) on Phishing probabilities.
- **Feature Pipeline Integrity Check**: Dummy check confirming feature key order, naming, and length are identical between extraction and training columns.
- **Permutation Importance & Generalization Report**: Automatically runs permutation tests on the holdout test set to detect feature bias and evaluates 11 unseen legitimate domains and paths (e.g. `huggingface.co/models`, `developer.mozilla.org`), saving the report.

---

## 3. End-to-End Execution Flow

```mermaid
sequenceDiagram
    participant CLI as train.py / predict.py
    participant Pipe as src.model.pipeline
    participant Feat as src.feature_extraction.extract_features
    participant ML as Selected Classifier
    participant SHAP as SHAP TreeExplainer

    CLI->>Pipe: Invoke predict_url(url, bundle)
    Pipe->>Feat: Invoke extract_features(url)
    Feat->>Feat: normalize_url (strip www. & trailing slash)
    Feat-->>Pipe: Return 16 raw features
    Pipe->>Pipe: Map TLD string to tld_encoded
    Pipe->>Pipe: Align columns to saved feature order
    Pipe->>ML: predict_proba(vector)
    ML-->>Pipe: Return class probabilities [Class 0: Phish, Class 1: Legit]
    Pipe->>Pipe: Evaluate Class 0 prob >= optimal_threshold
    Pipe->>SHAP: Compute shap values
    SHAP-->>Pipe: Return feature contributions for Class 0
    Pipe-->>CLI: Return unified prediction payload
```

---

## 4. Advanced Viva Voce Preparation Q&A

### Q1: What are the target label semantics in your project?
- **Answer**: We follow standard industry dataset semantics:
  - **`0 = Phishing`** (Target Threat Class)
  - **`1 = Legitimate`** (Negative/Baseline Class)

### Q2: How did you audit and resolve structural dataset bias to prevent the model from memorizing homepage properties?
- **Answer**: The raw PhiUSIIL dataset contains legitimate URLs that are exclusively root homepages (no paths, subdomains, or parameters), while phishing URLs contain multiple subdirectories and parameters.
  - **The Issue**: Models overfit on features like `slash_count` or `path_length` and predict any legitimate deep link (e.g. `https://python.org/downloads`) as Phishing.
  - **The Solution**: We implemented **Dynamic Data Augmentation** in `train.py`. During feature extraction, we augmented legitimate domains with subdomain, path, and query parameter variants. This broke the artificial structural correlation in the training set and forced the models to learn genuine threat indicators (suspicious keywords, hyphens, entropy, scheme).

### Q3: How do you map SHAP contributions to threat indicators?
- **Answer**: Since the threat class is `0` (Phishing), we extract and compute SHAP contributions specifically for Class 0.
  - A **positive SHAP value** (`val > 0`) increases the probability of class 0, indicating a **phishing threat trigger** (e.g. absence of HTTPS, presence of suspicious keywords).
  - A **negative SHAP value** (`val < 0`) decreases the probability of class 0, indicating a **protective legitimate indicator** (e.g. clean entropy, short URL length).
  - For models where SHAP outputs 1D values corresponding to Class 1, we multiply them by `-1.0` to align them with Class 0 (Phishing) contributions.

### Q4: Why did you select Random Forest over XGBoost in your final iteration?
- **Answer**: While XGBoost achieved slightly higher accuracy on the test set, **Random Forest** demonstrated vastly superior **out-of-sample generalization** on unseen domains and path structures. XGBoost's sequential boosting creates complex, non-linear decision splits that tend to overfit on dataset-specific details. Random Forest employs bootstrap aggregation (bagging) and randomized feature selection, which averages individual tree predictions and restricts variance, making it highly robust to unseen structures.
