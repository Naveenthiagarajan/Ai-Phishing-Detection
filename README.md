# AI-Powered Real-Time Phishing Detection and Prevention Framework

Phase 1 & Phase 2 (Module 2A) Deliverables for the final-year Computer Science project.

---

## 1. Project Overview

This framework implements an **offline machine learning pipeline** to classify URLs and email content as legitimate or phishing. It is fully self-contained and functions entirely offline without external network dependencies.

### Key Features
- **URL Lexical Detection (Phase 1)**: Extracts 16 local lexical/structural features from raw URL strings and classifies them using a robust Random Forest model.
- **URL Bias Mitigation**: Employs domain prefix normalization (`www.` stripping) and trailing slash equivalence to prevent overfitting on dataset-specific formatting artifacts.
- **Email NLP Classification (Phase 2 - Module 2A)**:
  - Parses raw email text bodies, automatically stripping HTML tags, scripts, and CSS.
  - Cleans, tokenizes, and filters English stopwords using an offline-first stopword dictionary.
  - Uses a lightweight TF-IDF Vectorizer to extract numerical text features.
  - Automatically compares Logistic Regression and Multinomial Naive Bayes models on a 600-sample offline text corpus and saves the best model (`models/email_nlp_model.joblib`).
  - Extracts all embedded URLs using regex and feeds them to the Phase 1 URL classifier.
  - Evaluates both scores using a weighted Risk Combiner engine (e.g. 40% text risk + 60% max URL risk) to generate a consolidated Email Threat Report.
- **Explainable AI (SHAP)**: Generates URL feature impact scores using `shap.TreeExplainer` specifically mapping Class 0 (Phishing) contributions to provide real-time classification reasoning.
- **FastAPI Endpoint Core**: Serves as the primary integration backend exposing REST API scanning gateways.

---

## 2. Directory Structure

```
AI_Phishing_Detection/
├── data/
│   ├── raw/
│   │   ├── PhiUSIIL_Phishing_URL_Dataset.csv # Raw URL dataset
│   │   ├── phishing_urls_clean.csv           # Sampled balanced URL dataset
│   │   └── email_dataset.csv                 # Generated offline email corpus
│   └── processed/
│       └── features.csv                       # Extracted URL features
├── src/
│   ├── preprocessing/
│   │   └── load_dataset.py                    # Dataset loading & balancing
│   ├── feature_extraction/
│   │   └── extract_features.py                # Extracts 16 local features with www. & slash normalization
│   ├── model/
│   │   └── pipeline.py                        # Central reusable URL prediction function
│   ├── email_nlp/
│   │   ├── email_parser.py                    # HTML stripping & embedded link extraction
│   │   ├── text_preprocessing.py              # Cleaning, tokenizing, stopword removal
│   │   ├── feature_engineering.py             # TF-IDF Vectorizer wrapper
│   │   ├── nlp_classifier.py                  # Text prediction and trigger term extractor
│   │   ├── train_nlp.py                       # Email classifier training pipeline
│   │   └── risk_combiner.py                   # Weighted scoring of email text & links
│   └── utils/
│       └── helpers.py                         # General utilities & entropy formulas
│
├── models/
│   ├── phishing_model.joblib                  # Serialized best URL model bundle
│   └── email_nlp_model.joblib                 # Serialized best Email text model bundle
├── outputs/
│   ├── confusion_matrix.png                   # Heatmap of URL classifications
│   ├── feature_importance.png                 # URL feature coefficients importance
│   ├── roc_curve.png                          # Receiver Operating Characteristic
│   ├── pr_curve.png                           # Precision-Recall curve
│   ├── generalization_report.txt              # Generalization performance report
│   └── generalization_report.txt              # Generalization performance report
├── tests/
│   └── test_framework.py                      # Automated unit test suite (URL and Email NLP tests)
├── docs/
│   └── SYSTEM_ARCHITECTURE.md                 # Flowcharts and architecture
├── requirements.txt                           # Dependencies list
├── train.py                                   # URL comparative training script
├── predict.py                                 # URL interactive explainability CLI
└── app.py                                     # FastAPI REST service
```

---

## 3. Installation

Ensure you have Python 3.11+ installed. Clone or copy the project files, and install dependencies:

```bash
# Install dependencies
pip install -r requirements.txt
```

---

## 4. How to Run

### Step 1: Model Training (URL Classifier)
Run `train.py` to sample data, extract local features, compare all four models, optimize decision bounds, run integrity audits, and save the best bundle with graphs:
```bash
python train.py
```

### Step 2: Model Training (Email NLP Classifier)
Run `train_nlp.py` to compile the offline corpus, extract TF-IDF features, compare Logistic Regression vs Multinomial Naive Bayes, find the optimal decision threshold, and save the best model bundle:
```bash
python -m src.email_nlp.train_nlp
```

### Step 3: Interactive Inference CLI (URL)
Use the CLI to test individual URLs with real-time SHAP explanation contributions:
```bash
python predict.py
```

### Step 4: Run FastAPI Web Service
Start the FastAPI server local daemon:
```bash
uvicorn app:app --reload
```
To scan a URL via POST requests:
```bash
curl -X POST "http://127.0.0.1:8000/scan/url" \
     -H "Content-Type: application/json" \
     -d '{"url": "https://github.com"}'
```

### Step 5: Run Automated Tests
Verify both URL classification and Email NLP modules:
```bash
python -m unittest tests/test_framework.py
```

---

## 5. Model Performance

### URL Classifier (Random Forest)
```
================================================================================
BEST MODEL TRAINING METRICS: Random Forest
================================================================================
Accuracy:          98.76%
Precision:         98.21%
Recall:            95.56%
F1-Score:          96.87%
ROC-AUC:           0.9959
Balanced Accuracy: 97.56%
Matthews Corrcoef: 0.9611
Decision Threshold: 0.4700
================================================================================
```

### Email NLP Classifier (Logistic Regression)
```
================================================================================
FINAL TRAINING SUMMARY - LOGISTIC REGRESSION
================================================================================
Accuracy           : 100.00%
Precision (Phish)  : 100.00%
Recall (Phish)     : 100.00%
F1-Score (Phish)   : 100.00%
Matthews Corrcoef  : 1.0000
Optimal Threshold  : 0.3900
================================================================================
```
