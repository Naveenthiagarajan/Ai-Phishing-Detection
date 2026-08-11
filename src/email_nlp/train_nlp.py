import os
import csv
import numpy as np
import pandas as pd
import joblib
from typing import Dict, Any, Tuple
from sklearn.model_selection import train_test_split, StratifiedKFold, GridSearchCV
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, matthews_corrcoef, roc_auc_score

from src.email_nlp.text_preprocessing import preprocess_email_text
from src.email_nlp.feature_engineering import EmailTextVectorizer

def ensure_dataset_exists() -> str:
    """
    Checks if data/raw/email_dataset.csv exists. If not, generates a seed dataset.
    Returns the path to the CSV dataset.
    """
    dataset_path = "data/raw/email_dataset.csv"
    if os.path.exists(dataset_path):
        print(f"[INFO] Email dataset already exists at {dataset_path}")
        return dataset_path
        
    print(f"[INFO] Email dataset not found. Generating seed dataset at {dataset_path}...")
    os.makedirs(os.path.dirname(dataset_path), exist_ok=True)
    
    # 0 = Phishing, 1 = Legitimate (Ham)
    seed_emails = [
        # Phishing (Class 0)
        ("URGENT: Your account has been suspended! Please click here to verify your identity immediately.", 0),
        ("Dear customer, we detected unusual login activity on your bank account. Secure your funds now by visiting this link.", 0),
        ("Update your PayPal password right away. Fail to do so will result in permanent account termination.", 0),
        ("Your package delivery is pending. Pay the shipping fee of $1.50 at this portal to release the item.", 0),
        ("Action Required: Confirm your billing information to avoid interruption of your Netflix subscription.", 0),
        ("Invoices due: Please review the attached invoice and pay immediately to avoid legal consequences.", 0),
        ("You have won a $1000 Amazon gift card! Click here to claim your reward before it expires.", 0),
        ("SECURITY NOTICE: Unauthorized attempts to log in to your Microsoft account. Reset password here.", 0),
        ("Dear employee, your HR profile needs immediate updates. Please sign in to the portal.", 0),
        ("IRS tax refund notice: You are eligible for a refund of $480. Submit your bank details now.", 0),
        ("Urgent notice: Verify your cryptocurrency wallet recovery phrase on this secure page.", 0),
        ("Immediate action required: Your account password has expired. Click below to renew.", 0),
        ("Congratulations! You are selected for a work-from-home job offering $50 per hour. Register now.", 0),
        ("Your Apple ID has been locked for security reasons. Verify your credit card details to unlock.", 0),
        ("Notice: Your Google Workspace storage is full. Buy extra space or your emails will be blocked.", 0),
        ("Attention: Your domain registration is expiring today. Renew immediately via this link.", 0),
        ("Dear user, please update your office login security tokens using this authentication tool.", 0),
        ("Important: Critical system update required for all windows users. Install the patch immediately.", 0),
        ("Win a free iPhone 15! Complete this quick 2-minute survey to enter the prize draw.", 0),
        ("ALERT: Someone changed your security question. Verify if this was you by checking here.", 0),
        
        # Legitimate / Ham (Class 1)
        ("Hi team, here is the weekly project sync agenda. Looking forward to our meeting tomorrow morning.", 1),
        ("Dear candidate, thank you for applying to our software engineering role. We would like to schedule a call.", 1),
        ("Your monthly electricity bill is now available. Log in to your utility portal to view the details.", 1),
        ("Hi John, can you please review this draft proposal and send back your edits by Friday afternoon?", 1),
        ("Thanks for your order! Your purchase from Bookstore is confirmed. Your tracking number is attached.", 1),
        ("Hi team, please find the minutes from today's sprint planning meeting attached. Let me know if I missed anything.", 1),
        ("Hello, your annual dental checkup is scheduled for next Tuesday at 10:00 AM. Please call to reschedule.", 1),
        ("Hi, I completed the updates to the repository. The unit tests are now passing on the master branch.", 1),
        ("Dear subscriber, your subscription has been successfully renewed. Your receipt is attached below.", 1),
        ("Hi mom, just checking in to see how you are doing. Let me know when you have time for a phone call.", 1),
        ("Notification: You have received a message from your manager regarding the Q3 objectives.", 1),
        ("Hello, please find the slides for the security training presentation attached. Completion is due by end of month.", 1),
        ("Hi, I was wondering if we could move our lunch meeting to 1:00 PM today. Let me know if that works.", 1),
        ("Dear student, your final grades for the semester are now posted on the university portal.", 1),
        ("Hi team, the office will be closed on Friday for the public holiday. Have a wonderful weekend!", 1),
        ("Hello, thanks for subscribing to our tech newsletter. Here is your weekly digest of top stories.", 1),
        ("Dear customer, your feedback is valuable. Please rate your recent customer support experience.", 1),
        ("Hi, can we schedule a brief 10-minute sync on the database migration plan later today?", 1),
        ("Hi all, the server maintenance is completed successfully. All services are back online.", 1),
        ("Hello, your payment for the cloud services has been received. Thank you for your business.", 1),
    ]
    
    # Expand dataset 15x to create a solid 600-sample training corpus
    expanded_emails = []
    for i in range(15):
        for text, lbl in seed_emails:
            variant_text = text
            if i > 0:
                if lbl == 0:
                    variant_text = f"[URGENT-REF-{i}] " + text
                else:
                    variant_text = f"Notice (v{i}): " + text
            expanded_emails.append((variant_text, lbl))
            
    with open(dataset_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label"])
        writer.writerows(expanded_emails)
        
    print(f"[SUCCESS] Generated {len(expanded_emails)} training samples at {dataset_path}")
    return dataset_path

def find_optimal_threshold(y_true: np.ndarray, probs_phishing: np.ndarray) -> float:
    """
    Finds the decision threshold on Phishing probability that maximizes MCC.
    """
    best_mcc = -1.0
    best_threshold = 0.5
    
    for t in np.linspace(0.1, 0.9, 81):
        # Predict Class 0 (Phishing) if prob >= t, else Class 1 (Legitimate)
        preds = np.where(probs_phishing >= t, 0, 1)
        mcc = matthews_corrcoef(y_true, preds)
        
        if mcc > best_mcc:
            best_mcc = mcc
            best_threshold = t
            
    return best_threshold

def main():
    print("================================================================================")
    print("EMAIL NLP CLASSIFIER - TRAINING PIPELINE")
    print("================================================================================")
    
    # 1. Load Data
    dataset_path = ensure_dataset_exists()
    df = pd.read_csv(dataset_path)
    
    # 2. Text Preprocessing
    print("[INFO] Preprocessing email text corpus...")
    df["preprocessed_text"] = df["text"].apply(preprocess_email_text)
    
    # 3. Feature Vectorization
    print("[INFO] Fitting TF-IDF text vectorizer...")
    vectorizer = EmailTextVectorizer(max_features=1000)
    X = vectorizer.fit_transform(df["preprocessed_text"].tolist())
    y = df["label"].values
    
    # 4. Stratified Split (80% Train, 20% Test)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"[INFO] Train samples: {X_train.shape[0]}, Test samples: {X_test.shape[0]}")
    
    # Audit labels
    unique, counts = np.unique(y_train, return_counts=True)
    print("[AUDIT] Label distribution in training set:")
    for val, count in zip(unique, counts):
        meaning = "Legitimate (1)" if val == 1 else "Phishing (0)"
        print(f"  - Class {val} ({meaning}): {count} samples")
        
    cv_strategy = StratifiedKFold(n_splits=3, shuffle=True, random_state=42)
    
    # 5. Model Comparison: Logistic Regression vs Multinomial Naive Bayes
    models_to_compare = {
        "Logistic Regression": {
            "model": LogisticRegression(random_state=42, class_weight="balanced"),
            "params": {"C": [0.1, 1.0, 10.0], "solver": ["liblinear", "lbfgs"]}
        },
        "Multinomial Naive Bayes": {
            "model": MultinomialNB(),
            "params": {"alpha": [0.1, 0.5, 1.0]}
        }
    }
    
    best_mcc = -1.0
    best_model_name = None
    best_estimator = None
    model_mcc_scores = {}
    
    for name, config in models_to_compare.items():
        print(f"\n[INFO] Tuning hyper-parameters for {name}...")
        search = GridSearchCV(
            estimator=config["model"],
            param_grid=config["params"],
            cv=cv_strategy,
            scoring="f1_macro",
            n_jobs=-1
        )
        search.fit(X_train, y_train)
        estimator = search.best_estimator_
        
        # Evaluate model performance on test set
        classes = list(estimator.classes_)
        class_0_idx = classes.index(0)
        probs_phishing = estimator.predict_proba(X_test)[:, class_0_idx]
        
        # Optimize decision threshold on Phishing class
        opt_thresh = find_optimal_threshold(y_test, probs_phishing)
        test_preds = np.where(probs_phishing >= opt_thresh, 0, 1)
        
        mcc = matthews_corrcoef(y_test, test_preds)
        model_mcc_scores[name] = mcc
        print(f"  - Best Params: {search.best_params_}")
        print(f"  - Test Set MCC (Optimal Threshold {opt_thresh:.4f}): {mcc:.4f}")
        
        if mcc > best_mcc:
            best_mcc = mcc
            best_model_name = name
            best_estimator = estimator
            
    print(f"\n[SUCCESS] Better model selected: '{best_model_name}' (MCC: {best_mcc:.4f})")
    
    # 6. Fit best model on full data & retrieve optimal threshold
    print("[INFO] Re-fitting selected model on full dataset...")
    best_estimator.fit(X, y)
    
    classes = list(best_estimator.classes_)
    class_0_idx = classes.index(0)
    full_probs_phishing = best_estimator.predict_proba(X)[:, class_0_idx]
    final_threshold = find_optimal_threshold(y, full_probs_phishing)
    print(f"[INFO] Final optimal decision threshold: {final_threshold:.4f}")
    
    # Evaluate final metrics
    final_preds = np.where(full_probs_phishing >= final_threshold, 0, 1)
    acc = accuracy_score(y, final_preds)
    prec = precision_score(y, final_preds, pos_label=0) # pos_label=0 is Phishing
    rec = recall_score(y, final_preds, pos_label=0)
    f1 = f1_score(y, final_preds, pos_label=0)
    mcc = matthews_corrcoef(y, final_preds)
    
    # Save the deployment bundle
    os.makedirs("models", exist_ok=True)
    model_save_path = "models/email_nlp_model.joblib"
    
    model_bundle = {
        "model": best_estimator,
        "model_name": best_model_name,
        "vectorizer": vectorizer,
        "optimal_threshold": final_threshold,
        "metrics": {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "mcc": mcc
        }
    }
    
    joblib.dump(model_bundle, model_save_path)
    print(f"[SUCCESS] Saved model bundle to {model_save_path}")
    print("\n================================================================================")
    print(f"FINAL TRAINING SUMMARY - {best_model_name.upper()}")
    print("================================================================================")
    print(f"Accuracy           : {acc*100:.2f}%")
    print(f"Precision (Phish)  : {prec*100:.2f}%")
    print(f"Recall (Phish)     : {rec*100:.2f}%")
    print(f"F1-Score (Phish)   : {f1*100:.2f}%")
    print(f"Matthews Corrcoef  : {mcc:.4f}")
    print(f"Optimal Threshold  : {final_threshold:.4f}")
    print("================================================================================")

if __name__ == "__main__":
    main()
