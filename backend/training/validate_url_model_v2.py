# ============================================================
# SENTINEL AI - V2 URL MODEL VALIDATION
# Uses the V2 candidate and its saved validation-selected threshold.
# Does not train the model or change the threshold.
# ============================================================

import os
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, roc_auc_score
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")

MODEL_PATH = os.environ.get(
    "SENTINEL_V2_VALIDATE_MODEL",
    os.path.join(MODEL_DIR, "url_phishing_model_v2_candidate.joblib")
)
THRESHOLD_PATH = os.environ.get(
    "SENTINEL_V2_VALIDATE_THRESHOLD",
    os.path.join(MODEL_DIR, "url_phishing_model_v2_candidate_threshold.json")
)
DATASET_PATH = os.environ.get("SENTINEL_V2_VALIDATE_DATASET", "").strip()
RESULT_PATH = os.environ.get(
    "SENTINEL_V2_VALIDATE_RESULTS",
    os.path.join(BASE_DIR, "v2_independent_validation_results.csv")
)

SMOKE_URLS = [
    "https://google.com",
    "https://www.google.com/",
    "https://accounts.google.com",
    "https://accounts.google.com/",
    "https://microsoft.com",
    "https://login.microsoftonline.com/",
    "https://www.microsoft.com/",
    "https://github.com",
    "https://amazon.in",
    "https://www.amazon.in/",
    "https://www.flipkart.com",
    "https://www.meesho.com",
    "https://discord.org.ua/",
    "https://www.discord.org.ua",
    "https://example.com",
    "https://example.com/login",
    "https://email302.com/l/test/-/www.paypal.com/cgi-bin",
    "https://paypal-security-check.example.com",
    "https://verify-bank-account.example.com",
    "https://login.microsoftonline.com/common/oauth2/authorize"
]


def print_metrics(y_true, probabilities, threshold, title):
    predictions = (probabilities >= threshold).astype(int)
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
    print("\n" + "=" * 68)
    print(title)
    print("=" * 68)
    print(f"Threshold: {threshold:.6f}")
    print(f"Accuracy:  {accuracy_score(y_true, predictions):.4f}")
    print(f"Precision: {precision_score(y_true, predictions, zero_division=0):.4f}")
    print(f"Recall:    {recall_score(y_true, predictions, zero_division=0):.4f}")
    print(f"F1-score:  {f1_score(y_true, predictions, zero_division=0):.4f}")
    print("Confusion matrix [[TN, FP], [FN, TP]]:")
    print(matrix)
    print(classification_report(
        y_true, predictions, labels=[0, 1],
        target_names=["Legitimate", "Phishing"], zero_division=0
    ))
    if len(np.unique(y_true)) == 2:
        print(f"ROC-AUC:   {roc_auc_score(y_true, probabilities):.4f}")
    return predictions


print("\nLoading Sentinel AI V2 candidate...")
if not os.path.isfile(MODEL_PATH):
    raise FileNotFoundError(f"V2 candidate model not found: {MODEL_PATH}")
if not os.path.isfile(THRESHOLD_PATH):
    raise FileNotFoundError(f"V2 threshold file not found: {THRESHOLD_PATH}")

model = joblib.load(MODEL_PATH)
with open(THRESHOLD_PATH, "r", encoding="utf-8") as file:
    threshold_data = json.load(file)

threshold = float(threshold_data["selected_threshold"])
classes = list(model.named_steps["classifier"].classes_)
if set(classes) != {0, 1}:
    raise RuntimeError(f"Unexpected model classes: {classes}")
phishing_index = classes.index(1)

print("Model:", MODEL_PATH)
print("Threshold:", threshold)
print("Model version:", threshold_data.get("model_version", "not specified"))

print("\nRunning smoke tests (these are not accuracy measurements)...")
smoke_probabilities = model.predict_proba(SMOKE_URLS)[:, phishing_index]
smoke_predictions = (smoke_probabilities >= threshold).astype(int)
for url, probability, prediction in zip(SMOKE_URLS, smoke_probabilities, smoke_predictions):
    label = "PHISHING" if prediction == 1 else "LEGITIMATE"
    print(f"{probability * 100:7.2f}% | {label:10s} | {url}")

if DATASET_PATH:
    print("\nLoading independent labelled validation data:", DATASET_PATH)
    if not os.path.isfile(DATASET_PATH):
        raise FileNotFoundError(f"Independent validation dataset not found: {DATASET_PATH}")
    validation_df = pd.read_csv(DATASET_PATH)
    columns = {str(column).strip().lower(): column for column in validation_df.columns}
    if "url" not in columns or "label" not in columns:
        raise ValueError(
            "Independent validation CSV must contain columns named 'url' and 'label'."
        )

    validation_df = validation_df[[columns["url"], columns["label"]]].copy()
    validation_df.columns = ["url", "label"]
    validation_df.dropna(subset=["url", "label"], inplace=True)
    validation_df["url"] = validation_df["url"].astype(str).str.strip()
    validation_df["label"] = pd.to_numeric(validation_df["label"], errors="coerce")
    validation_df.dropna(subset=["label"], inplace=True)
    validation_df = validation_df[validation_df["label"].isin([0, 1])].copy()
    validation_df["label"] = validation_df["label"].astype(int)
    validation_df.drop_duplicates(subset=["url"], inplace=True)

    if validation_df.empty or set(validation_df["label"].unique()) != {0, 1}:
        raise ValueError(
            "Independent data must contain both internal labels: "
            "0=legitimate, 1=phishing."
        )

    urls = validation_df["url"].to_numpy()
    actual = validation_df["label"].to_numpy()
    probabilities = model.predict_proba(urls)[:, phishing_index]
    predictions = print_metrics(actual, probabilities, threshold, "V2 INDEPENDENT VALIDATION")

    output = validation_df.copy()
    output["phishing_probability"] = probabilities
    output["selected_threshold"] = threshold
    output["predicted_label"] = predictions
    output["actual_class"] = output["label"].map({0: "Legitimate", 1: "Phishing"})
    output["predicted_class"] = output["predicted_label"].map({0: "Legitimate", 1: "Phishing"})
    output.to_csv(RESULT_PATH, index=False)
    print("\nDetailed results saved to:", RESULT_PATH)
else:
    print(
        "\nNo independent labelled dataset supplied. "
        "Smoke-test scores are not a performance evaluation."
    )

print("\nValidation completed. No model or threshold files were changed.")
