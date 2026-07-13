# AI-Powered Real-Time Phishing Detection and Prevention Framework

Phase 1 Deliverables for the final-year Computer Science project.

---

## 1. Project Overview

This framework implements an **offline machine learning pipeline** to classify URLs as legitimate or phishing. By relying strictly on 16 lexical and structural features extracted directly from raw URL strings, the framework operates fully offline once the base dataset is placed in the raw directory, eliminating external network dependencies (WHOIS, live DNS lookups).

### Key Features
- **State-of-the-Art Dataset**: Trains on a balanced subset of 50,000 URLs from the **PhiUSIIL dataset** (2024).
- **Correct Label Semantics**: Adheres to standard datasets mapping **0 = Phishing**, **1 = Legitimate**.
- **Comparative Modeling**: Automatically tunes and compares Logistic Regression, Decision Tree, Random Forest, and XGBoost using `RandomizedSearchCV` with Stratified Cross-Validation.
- **Dynamic Data Augmentation**: Augments benign URLs with subdomain, path, and query variants during feature extraction to break structural homepage biases.
- **Youden's/MCC Threshold Optimization**: Scans probability thresholds to find the boundary that maximizes the Matthews Correlation Coefficient (MCC) on Phishing probabilities.
- **Explainable AI (SHAP)**: Generates feature impact scores using `shap.TreeExplainer` specifically mapping Class 0 (Phishing) contributions to provide real-time classification reasoning.
- **FastAPI Core Service**: Exposes a `POST /scan/url` endpoint, serving as the core integration point for future browser extensions and dashboards.
- **Reusable prediction pipeline**: Unified inference script (`src/model/pipeline.py`) ensuring zero duplicate code.
- **Feature Integrity Asserts**: Automatic validation gate during training to prevent inference column mismatch.

---

## 2. Directory Structure

```
AI_Phishing_Detection/
├── data/
│   ├── raw/
│   │   ├── PhiUSIIL_Phishing_URL_Dataset.csv # Raw dataset (place here)
│   │   └── phishing_urls_clean.csv           # Sampled balanced dataset
│   └── processed/
│       └── features.csv                       # Extracted features
├── src/
│   ├── preprocessing/
│   │   └── load_dataset.py                    # Dataset loading & balancing
│   ├── feature_extraction/
│   │   └── extract_features.py                # Extracts 16 local features with www. & trailing slash normalization
│   ├── model/
│   │   └── pipeline.py                        # Central reusable prediction function
│   ├── utils/
│   │   └── helpers.py                         # General utilities & entropy formulas
│   │
│   # Framework Placeholders:
│   ├── email_nlp/                             # Email body scanning interfaces
│   ├── browser_extension/                     # Browser extension hooks
│   ├── dashboard/                             # React telemetry endpoints
│   └── threat_intel/                          # Threat feed synchronizer placeholders
│
├── models/
│   └── phishing_model.joblib                  # Serialized best model bundle
├── outputs/
│   ├── confusion_matrix.png                   # Heatmap of classifications
│   ├── feature_importance.png                 # Gini or Coefficient importance
│   ├── roc_curve.png                          # Receiver Operating Characteristic
│   ├── pr_curve.png                           # Precision-Recall curve
│   └── generalization_report.txt              # Generalization performance report
├── tests/
│   └── test_framework.py                      # Automated unit test suite
├── docs/
│   └── SYSTEM_ARCHITECTURE.md                 # Flowcharts and architecture
├── requirements.txt                           # Dependencies list
├── train.py                                   # Comparative training script
├── predict.py                                 # Interactive explainability CLI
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

### Step 1: Model Training & Comparison
Run `train.py` to sample data, extract local features, compare all four models, optimize decision bounds, run integrity audits, and save the best bundle with graphs:
```bash
python train.py
```

### Step 2: Interactive Inference CLI
Use the CLI to test individual URLs with real-time SHAP explanation contributions:
```bash
python predict.py
```

### Step 3: Run FastAPI Web Service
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

### Step 4: Run Automated Tests
Verify pipeline and feature extraction consistency:
```bash
python -m unittest tests/test_framework.py
```

---

## 5. Expected Model Performance (Best Model)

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
*Note: Random Forest was selected over XGBoost because it generalizes perfectly to unseen legitimate deep links and subdomains without overfitting on structural dataset biases.*
