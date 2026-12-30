# ============================================================
# SENTINEL AI - CANDIDATE URL MODEL VALIDATOR
# Uses the threshold selected by the training script.
# This script does NOT optimize or change the threshold.
# ============================================================

import os
import json
import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, roc_auc_score
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")

MODEL_PATH = os.environ.get(
    "SENTINEL_VALIDATE_MODEL",
    os.path.join(MODEL_DIR, "url_phishing_model_candidate.joblib")
)
THRESHOLD_PATH = os.environ.get(
    "SENTINEL_VALIDATE_THRESHOLD",
    os.path.join(MODEL_DIR, "url_phishing_model_candidate_threshold.json")
)
LABELED_DATASET_PATH = os.environ.get(
    "SENTINEL_VALIDATE_DATASET", ""
)
OUTPUT_PATH = os.environ.get(
    "SENTINEL_VALIDATE_OUTPUT",
    os.path.join(BASE_DIR, "independent_validation_results.csv")
)

SMOKE_TEST_URLS = [
    "https://www.google.com",
    "https://www.microsoft.com",
    "https://www.amazon.com",
    "https://www.wikipedia.org",
    "https://www.github.com",
    "https://www.youtube.com",
    "https://www.apple.com",
    "https://www.linkedin.com",
    "https://www.python.org",
    "https://www.ilovepdf.com",
    "https://accounts.google.com",
    "https://mail.google.com",
    "https://www.flipkart.com",
    "https://www.meesho.com",
    "https://example.com",
    "https://example.com/login",
]

print("\nLoading Sentinel AI candidate URL model...")

if not os.path.isfile(MODEL_PATH):
    raise FileNotFoundError(f"Candidate model not found: {MODEL_PATH}")
if not os.path.isfile(THRESHOLD_PATH):
    raise FileNotFoundError(f"Threshold JSON not found: {THRESHOLD_PATH}")

model = joblib.load(MODEL_PATH)
with open(THRESHOLD_PATH, "r", encoding="utf-8") as file:
    threshold_data = json.load(file)

if isinstance(threshold_data, (int, float)):
    threshold = float(threshold_data)
elif isinstance(threshold_data, dict):
    threshold = threshold_data.get("selected_threshold")
    if threshold is None:
        raise ValueError("Threshold JSON has no 'selected_threshold' value.")
    threshold = float(threshold)
else:
    raise ValueError("Unsupported threshold JSON format.")

if not 0.0 <= threshold <= 1.0:
    raise ValueError(f"Invalid threshold: {threshold}")

try:
    classes = list(model.named_steps["classifier"].classes_)
except (AttributeError, KeyError) as error:
    raise ValueError("Unexpected model pipeline or classifier structure.") from error

if set(classes) != {0, 1}:
    raise ValueError(f"Expected class labels 0 and 1; found {classes}")
phishing_index = classes.index(1)

print("Candidate model loaded.")
print(f"Selected validation threshold: {threshold:.6f}")
print("Class convention: 0 = Legitimate, 1 = Phishing")


def predict_urls(urls):
    probabilities = model.predict_proba(urls)[:, phishing_index]
    predicted = (probabilities >= threshold).astype(int)
    return pd.DataFrame({
        "url": urls,
        "phishing_probability": probabilities,
        "threshold": threshold,
        "predicted_label": predicted,
        "prediction": pd.Series(predicted).map(
            {0: "Legitimate", 1: "Phishing"}
        ).to_numpy(),
    })


# Smoke tests are illustrative only and have no verified ground-truth labels.
print("\n========== SMOKE TESTS (NOT A BENCHMARK) ==========")
smoke_df = predict_urls(SMOKE_TEST_URLS)
print(smoke_df.to_string(index=False, formatters={
    "phishing_probability": lambda value: f"{value * 100:.2f}%"
}))

if not LABELED_DATASET_PATH:
    print("\nNo labelled independent dataset supplied.")
    print("Smoke tests cannot establish accuracy, precision, recall or F1.")
    smoke_df.to_csv(OUTPUT_PATH, index=False)
    print("Smoke-test results saved:", OUTPUT_PATH)
    raise SystemExit(0)

if not os.path.isfile(LABELED_DATASET_PATH):
    raise FileNotFoundError(
        f"Independent labelled CSV not found: {LABELED_DATASET_PATH}"
    )

labelled = pd.read_csv(LABELED_DATASET_PATH)
if not {"url", "label"}.issubset(labelled.columns):
    raise ValueError("Independent CSV must contain columns: url,label")

labelled = labelled[["url", "label"]].copy()
labelled.dropna(subset=["url", "label"], inplace=True)
labelled["url"] = labelled["url"].astype(str).str.strip()
labelled = labelled[labelled["url"] != ""].copy()
labelled["label"] = pd.to_numeric(labelled["label"], errors="coerce")
labelled.dropna(subset=["label"], inplace=True)
labelled = labelled[labelled["label"].isin([0, 1])].copy()
labelled["label"] = labelled["label"].astype(int)
labelled.drop_duplicates(subset=["url"], keep="first", inplace=True)

if labelled.empty or labelled["label"].nunique() != 2:
    raise ValueError(
        "Independent dataset must contain both labels: "
        "0=Legitimate and 1=Phishing."
    )

results = predict_urls(labelled["url"].tolist())
results["actual_label"] = labelled["label"].to_numpy()
results["actual_class"] = results["actual_label"].map(
    {0: "Legitimate", 1: "Phishing"}
)
results["correct"] = (
    results["predicted_label"] == results["actual_label"]
)

y_true = results["actual_label"]
y_pred = results["predicted_label"]
tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

print("\n========== LABELLED INDEPENDENT EVALUATION ==========")
print("Evaluation URLs:", len(results))
print(f"Accuracy:  {accuracy_score(y_true, y_pred):.4f}")
print(f"Precision: {precision_score(y_true, y_pred, zero_division=0):.4f}")
print(f"Recall:    {recall_score(y_true, y_pred, zero_division=0):.4f}")
print(f"F1-score:  {f1_score(y_true, y_pred, zero_division=0):.4f}")
print(f"False-positive rate: {fp / (fp + tn):.4f}" if fp + tn else "False-positive rate: N/A")
print(f"False-negative rate: {fn / (fn + tp):.4f}" if fn + tp else "False-negative rate: N/A")

try:
    auc = roc_auc_score(y_true, results["phishing_probability"])
    print(f"ROC-AUC:   {auc:.4f}")
except ValueError:
    print("ROC-AUC:   unavailable")

print("\nConfusion matrix [[TN, FP], [FN, TP]]:")
print([[int(tn), int(fp)], [int(fn), int(tp)]])
print("\nClassification report:")
print(classification_report(
    y_true, y_pred, labels=[0, 1],
    target_names=["Legitimate", "Phishing"],
    zero_division=0
))

print("\nFalse positives:")
print(results[
    (results["actual_label"] == 0) & (results["predicted_label"] == 1)
][["url", "phishing_probability"]].to_string(index=False))

print("\nFalse negatives:")
print(results[
    (results["actual_label"] == 1) & (results["predicted_label"] == 0)
][["url", "phishing_probability"]].to_string(index=False))

results.to_csv(OUTPUT_PATH, index=False)
print("\nIndependent validation results saved:", OUTPUT_PATH)
