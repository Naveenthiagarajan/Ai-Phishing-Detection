# System Architecture - Phase 1 Framework

This document outlines the software architecture and component design of the **AI-Powered Real-Time Phishing Detection and Prevention Framework** (Phase 1).

---

## 1. Modular Architectural Design

The framework is decoupled into distinct layers to ensure separation of concerns, scalability, and maintainability (SOLID compliance):

```mermaid
graph TD
    A[Data Layer] -->|Raw URLs| B[Feature Engineering Layer]
    B -->|Numerical Feature Vectors| C[Model Layer]
    C -->|Class Labels & Probabilities| D[Presentation CLI]
    C -->|Unified Prediction Pipeline| E[FastAPI REST API]
```

1. **Data Layer (`src/preprocessing/`)**: Profiles raw files, cleans missing/duplicate rows, filters invalid URLs, and samples balanced training subsets.
2. **Feature Engineering Layer (`src/feature_extraction/`)**: Implements URL normalization (`www.` prefix and root trailing slash removal) and deterministic string parsing algorithms to convert raw text into a 16-dimensional numeric feature signature.
3. **Model Layer (`src/model/`)**: Performs randomized searches across multiple models on structurally augmented data, optimizes decision thresholds via Matthews Correlation Coefficient on Phishing probabilities, and validates feature alignment.
4. **Presentation CLI (`predict.py`)**: Interactively ingests client queries, performs single-sample pipeline transformations, and renders predictive explanations.
5. **FastAPI REST API (`app.py`)**: Exposes classification endpoints for React frontends or Browser Extensions.

---

## 2. Reusable Component Collaboration Diagram

The diagram below details the structural interactions across files during model training and inference:

```mermaid
classDiagram
    class LoadDataset {
        +is_valid_url(url: str) bool
        +load_and_preprocess_data() DataFrame
    }

    class ExtractFeatures {
        +normalize_url(url: str) str
        +extract_features(url: str) Dict
        +batch_extract_features(urls: List) DataFrame
    }

    class ModelPipeline {
        +load_model_bundle(model_path: str) Dict
        +predict_url(url: str, bundle: Dict) Dict
    }

    class TrainPipeline {
        +find_optimal_threshold(y_true, y_prob) float
        +main() void
    }

    class PredictCLI {
        +main() void
    }

    class FastAPIApp {
        +scan_url(request: ScanRequest) ScanResponse
    }

    TrainPipeline --> LoadDataset : invokes
    TrainPipeline --> ExtractFeatures : invokes
    ModelPipeline --> ExtractFeatures : invokes
    PredictCLI --> ModelPipeline : invokes
    FastAPIApp --> ModelPipeline : invokes
```

---

## 3. Model Serialization & Portability Pattern

To keep Phase 1 highly portable and offline-first, we use a **bundled serialization pattern**:
- We serialize a single structured dictionary bundle:
  ```python
  model_bundle = {
      "model": best_estimator,          # Selected ML model object (e.g. Random Forest)
      "model_name": model_name,          # Model type name (string)
      "feature_cols": feature_cols,      # List of exact features used (order matters!)
      "tld_mapping": tld_mapping,        # Dictionary of Top-30 TLD categories to integers
      "optimal_threshold": threshold,    # Threshold maximizing MCC on Phishing prob
      "training_date": date_string,      # Date and time of training
      "shap_explainer": shap_explainer,  # Fitted SHAP TreeExplainer or LinearExplainer
      "metrics": training_metrics        # Dictionary of training metrics
  }
  ```
- **Inference Pipeline Decoupling**: Both `predict.py` and `app.py` load this single file (`models/phishing_model.joblib`) and call the shared prediction pipeline function `predict_url()` in `src/model/pipeline.py`. This ensures zero duplicate logic, preventing drift in feature shapes or prediction calculations.
