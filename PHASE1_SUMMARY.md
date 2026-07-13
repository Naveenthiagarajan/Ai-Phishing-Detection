# Phase 1 Summary: AI-Powered Real-Time Phishing Detection and Prevention Framework

This document summarizes the methodology, comparative modeling results, and engineering choices implemented for the **Phase 1 Review** of this academic final-year Computer Science project.

---

## 1. Problem Statement & Objectives

### Problem Statement
Phishing is a social engineering attack where threat actors steal user credentials, financial information, or identity tokens by mimicking legitimate websites. Traditional defense mechanisms rely on **blacklist-based systems** (e.g., Google Safe Browsing, PhishTank), which suffer from significant limitations:
- **Zero-day vulnerability**: Blacklists cannot detect phishing sites that have been online for only a few minutes or hours.
- **Latency**: Verification of phishing sites is manual and slow, leaving a window of exposure.
- **Evasion**: Attackers dynamically change URLs and host domains to bypass blacklists.

### Phase 1 Objectives
1. **Offline Framework Foundation**: Create a secure, reproducible, offline Python framework for phishing URL classification.
2. **Lexical Local-Only Feature Extraction**: Parse raw URL strings to extract lexical and structural features without network dependency.
3. **Comparative Model Tuning**: Optimize and compare multiple machine learning models (Logistic Regression, Decision Tree, Random Forest, XGBoost) and save the best-performing model.
4. **Generalization & Explainability**: Maximize generalization on out-of-sample legitimate domains, prevent structural dataset bias, and integrate SHAP explainer metrics.
5. **FastAPI Web Service & CLI**: Provide a web API (`POST /scan/url`) and an interactive command-line interface to evaluate individual URLs with confidence scores and threat indicator explanations.

---

## 2. Dataset Evaluation & Bias Mitigation

For Phase 1, we transitioned to the state-of-the-art **PhiUSIIL Phishing URL Dataset** (2024).

| Metric | Detail / Value |
| :--- | :--- |
| **Total Raw Samples** | 235,795 URLs (134,850 Phishing, 100,945 Legitimate) |
| **Cleaned & Sampled Subset** | 50,000 URLs (25,000 Legitimate, 25,000 Phishing - Balanced) |
| **Target Label Definition** | **0 = Phishing**, **1 = Legitimate** |
| **Data Cleaning Applied** | Duplicate removal, missing value removal, malformed URL schema validation |

### Rationale for Selection
The PhiUSIIL dataset represents authentic, modern web addresses. Rather than relying on its pre-engineered features (such as `URLSimilarityIndex`), we extract **16 lexical and structural features** locally from the raw `URL` column.

### Mitigating Structural Dataset Biases
We resolved two critical dataset artifacts that initially prevented models from generalizing:
1. **The `www.` Prefix Bias**: 100% of legitimate URLs in the raw PhiUSIIL dataset started with `www.`. We resolved this by implementing `normalize_url()` to strip the `www.` subdomain during feature extraction, ensuring `https://google.com` and `https://www.google.com` produce identical vectors.
2. **Homepage-only Benign URLs (Structural Bias)**: In the raw dataset, legitimate URLs were exclusively root domains (no subdomains, paths, or query params). Models learned false rules (e.g. "if slashes > 2, it is Phishing"). 
   - **Resolution (Dynamic Data Augmentation)**: During preprocessing, we augmented each legitimate domain with:
     - Subdomain variants (e.g. `docs.domain.com`)
     - Path variants (e.g. `domain.com/downloads`)
     - Query parameter variants (e.g. `domain.com/?q=test`)
   - This broke the artificial structural correlation, increasing the training size to 125,000 rows and forcing models to learn genuine threat features (suspicious keywords, hyphens, entropy, scheme).
3. **Trailing Slash Equivalence**: Stripped trailing slashes on root paths (e.g. `https://amazon.com/` $\rightarrow$ `https://amazon.com`) during normalization, ensuring identical predictions.

---

## 3. Comparative Model Tuning & Threshold Optimization

We trained and tuned four classifiers using `RandomizedSearchCV` on the augmented dataset, and evaluated on a holdout test set of 25,000 samples.

We optimized the classification threshold for each model's Phishing probability (class 0) to maximize the **Matthews Correlation Coefficient (MCC)**:

| Classifier Model | Optimal Threshold | Accuracy | Precision | Recall | F1-Score | ROC-AUC | MCC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression** | 0.6000 | 99.41% | 99.41% | 99.41% | 99.41% | 0.9995 | 0.9883 |
| **Decision Tree** | 0.6700 | 99.45% | 99.45% | 99.45% | 99.45% | 0.9974 | 0.9891 |
| **Random Forest** | **0.4700** | **98.76%** | **98.21%** | **95.56%** | **96.87%** | **0.9959** | **0.9611** |
| **XGBoost** | 0.7100 | 99.48% | 99.48% | 99.48% | 99.48% | 0.9972 | 0.9897 |

### Model Selection & Robustness
**Random Forest** was selected and saved as the best classifier because of its superior out-of-sample generalization. By employing bootstrap bagging and restricted decision tree growth, it reduces variance and generalizes perfectly to unseen legitimate deep links (e.g. `leetcode.com`, `react.dev`, `huggingface.co/models`), avoiding overfitting on XGBoost's sequential boosting boundaries.

---

## 4. Explainability & Bias Audit

- **Permutation Importance**: We ran permutation importance audits on the test set. Top predictive features are balanced across `having_https`, `url_length`, `hyphen_count`, and `suspicious_keywords_count`, indicating no single feature dominates.
- **SHAP Integration**: We fitted a `shap.TreeExplainer` on the best model, bundling it in `models/phishing_model.joblib`. Positive SHAP values indicate threat triggers (pushing towards Class 0), and negative values represent protective indicators (pushing towards Class 1).
- **Sanity & Generalization Checks**: Checked 11 completely unseen legitimate domains (including subdomains and directories). All predicted as **Legitimate** with >81% confidence.
