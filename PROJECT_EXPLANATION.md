# Project Explanation & Viva Preparation Guide

This document provides a comprehensive breakdown of the project architecture, files, and functions, followed by flow diagrams and a sample Q&A to prepare for academic viva-voce examinations.

---

## 1. Directory Structure Explanation

The framework is structured to keep data engineering, modeling, inference, and endpoints decoupled (SOLID principles):

- `data/`: Data Lifecycle directory.
  - `raw/`: Stores the raw URL dataset (`PhiUSIIL_Phishing_URL_Dataset.csv`), balanced URL list (`phishing_urls_clean.csv`), and offline email dataset (`email_dataset.csv`).
  - `processed/`: Stores the extracted features (`features.csv`).
- `src/`: Core framework package.
  - `preprocessing/`: Preprocessing pipelines.
    - `load_dataset.py`: Automatic column detection, duplicate cleaning, malformed filter, and balanced sampling.
  - `feature_extraction/`: Extractors.
    - `extract_features.py`: Extracts 16 local lexical/structural features from raw URL strings, normalizing the `www.` prefix and trailing root slashes.
  - `model/`: Inference modules.
    - `pipeline.py`: Unified, reusable prediction function combining TLD encoding, optimal threshold matching on Class 0, and SHAP calculations.
  - `email_nlp/`: Email body text scanning module.
    - `email_parser.py`: HTML tag stripping and regex-based URL extraction from raw email body.
    - `text_preprocessing.py`: Converts text to lowercase, strips punctuation/urls/emails, splits tokens, and filters English stopwords offline.
    - `feature_engineering.py`: Wraps `scikit-learn`'s `TfidfVectorizer` to handle TF-IDF fit-transformations of cleaned text.
    - `nlp_classifier.py`: Standardizes text loading, class-ordered confidence parsing, threat keyword mapping, and text-only explanation generation.
    - `train_nlp.py`: Offline training pipeline comparing Multinomial Naive Bayes vs Logistic Regression.
    - `risk_combiner.py`: Weighted risk scoring engine combining text threat score (40%) and maximum URL threat score (60%).
  - `utils/`: Reusable helpers.
    - `helpers.py`: Directory creator and Shannon Entropy calculators.
- `models/`: Stores the saved URL model bundle (`phishing_model.joblib`) and the Email NLP model bundle (`email_nlp_model.joblib`).
- `outputs/`: Stores performance evaluations (ROC Curve, PR Curve, Confusion Matrix, Feature Importance, Generalization Report).
- `tests/`: Automated unit tests (`test_framework.py`).
- `train.py`: URL comparative training script.
- `predict.py`: URL user-facing interactive CLI.
- `app.py`: FastAPI server exposing URL and Email classification APIs.

---

## 2. File and Function Breakdown (Email NLP Module)

### A. Parser: `src/email_nlp/email_parser.py`
- `strip_html_tags(text: str) -> str`: Strips HTML structural tags, `<style>`, and `<script>` elements using regex, leaving clean plain text.
- `extract_urls_from_text(text: str) -> List[str]`: Extracts standard `http/https` URLs from email body text, stripping trailing punctuation (like `.`, `,`, `?`) to preserve URL shape.

### B. Preprocessor: `src/email_nlp/text_preprocessing.py`
- `clean_text(text: str) -> str`: Converts text to lowercase, filters email addresses/URLs, and removes non-alphanumeric characters.
- `remove_stopwords(tokens: List[str]) -> List[str]`: Filters out common English stopwords (e.g. `the`, `a`, `your`, `please`) using an offline set to avoid internet dependencies.

### C. Feature Engineering: `src/email_nlp/feature_engineering.py`
- `EmailTextVectorizer`: Fits a `TfidfVectorizer` (with unigram and bigram features) on the preprocessed corpus and returns a compressed sparse matrix representing text tf-idf signatures.

### D. Classifier: `src/email_nlp/nlp_classifier.py`
- `predict_email_text(body, bundle)`: Preprocesses text, computes the tf-idf vector, runs inference, dynamically maps classes (`0 = Phishing`, `1 = Legitimate`), matches urgent threat keywords, and returns predicted confidence.

### E. Risk Combiner: `src/email_nlp/risk_combiner.py`
- `combine_email_and_url_risks(...)`: Combines the text threat score ($T$) and maximum URL threat score ($U$) using the weighted risk formula:
  $$\text{Score} = (W_{\text{text}} \times T) + (W_{\text{url}} \times \max(U))$$
  If no URLs are found, it defaults directly to the text threat score. It assigns an overall risk level (`Low`, `Medium`, or `High`) and produces a detailed joint explanation report.

---

## 3. End-to-End Execution Flow (Multi-Modal Scanner)

```mermaid
sequenceDiagram
    participant App as app.py / API Gateway
    participant Parser as src.email_nlp.email_parser
    participant Preproc as src.email_nlp.text_preprocessing
    participant NLP as src.email_nlp.nlp_classifier
    participant URLPipeline as src.model.pipeline
    participant Combiner as src.email_nlp.risk_combiner

    App->>Parser: Ingest raw email body (parse_raw_email)
    Parser-->>App: Return cleaned plain text & list of extracted URLs
    
    # Text Classification
    App->>Preproc: Preprocess cleaned plain text
    Preproc-->>NLP: Tokenized & filtered text string
    NLP->>NLP: Transform via TF-IDF & run Logistic Regression
    NLP-->>App: Return text threat score & keywords
    
    # URL Classification Loop
    loop For each extracted URL
        App->>URLPipeline: predict_url(url, url_bundle)
        URLPipeline-->>App: Return URL phishing probability & SHAP
    end
    
    # Risk Consolidation
    App->>Combiner: combine_email_and_url_risks(text_res, url_res)
    Combiner-->>App: Return Consolidated Threat Report (Unified Score & Risk Level)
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

### Q4: Why did you select Random Forest over XGBoost in your final URL classifier iteration?
- **Answer**: While XGBoost achieved slightly higher accuracy on the test set, **Random Forest** demonstrated vastly superior **out-of-sample generalization** on unseen domains and path structures. XGBoost's sequential boosting creates complex, non-linear decision splits that tend to overfit on dataset-specific details. Random Forest employs bootstrap aggregation (bagging) and randomized feature selection, which averages individual tree predictions and restricts variance, making it highly robust to unseen structures.

### Q5: Why is email body NLP scanning combined with URL scanning?
- **Answer**: Phishing campaigns rely on social engineering text to lure victims into opening malicious URLs. Evaluating only the URL ignores critical contextual triggers (e.g. credential urgency language, threat terms). By scanning both the text using NLP and the embedded links using URL heuristics, our framework provides a robust multi-modal assessment of the threat.

### Q6: Why did you compare Logistic Regression and Multinomial Naive Bayes for text classification?
- **Answer**: Naive Bayes (MNB) is the classic baseline for text classification due to its strong performance under conditional independence assumptions. Logistic Regression (LR) handles overlapping features better by optimizing coefficients globally. MNB can over-penalize unseen words, while LR provides smoother, calibrated probability estimates. By running a Stratified CV GridSearch over both, the pipeline automatically selects the model showing the highest Matthews Correlation Coefficient (MCC) on out-of-sample text.

### Q7: How does your risk combiner handle emails that contain multiple embedded URLs?
- **Answer**: Our weighted Risk Combiner adopts a **maximum-threat URL policy**. Phishing emails frequently embed both safe URLs (like legitimate privacy policies or brand links) alongside a single malicious landing page. An average score would dilute the danger. By taking the maximum phishing probability across all extracted URLs and combining it with the text NLP score, we ensure the email is correctly flagged even if only one link is malicious.
