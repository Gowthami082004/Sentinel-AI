
# ============================================================
# SENTINEL AI - V2 DOMAIN-AWARE URL PHISHING MODEL TRAINING
# Separate candidate artifacts; does not overwrite V1 or production.
# ============================================================

import os
import re
import json
import gc
import hashlib
import ipaddress
import warnings
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import tldextract

from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
    precision_score,
    recall_score,
    f1_score,
    precision_recall_curve
)

from training.url_features_v2 import (
    URLNormalizerV2,
    URLNumericFeaturesV2
)

warnings.filterwarnings("ignore")


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")

os.makedirs(MODEL_DIR, exist_ok=True)

DATASET_PATH = os.environ.get(
    "SENTINEL_TRAINING_DATA",
    os.path.join(BASE_DIR, "url_training_data.csv")
)

MODEL_PATH = os.environ.get(
    "SENTINEL_V2_MODEL_OUTPUT",
    os.path.join(
        MODEL_DIR,
        "url_phishing_model_v2_candidate.joblib"
    )
)

THRESHOLD_PATH = os.environ.get(
    "SENTINEL_V2_THRESHOLD_OUTPUT",
    os.path.join(
        MODEL_DIR,
        "url_phishing_model_v2_candidate_threshold.json"
    )
)

REPORT_PATH = os.environ.get(
    "SENTINEL_V2_TRAINING_REPORT",
    os.path.join(
        MODEL_DIR,
        "url_phishing_model_v2_candidate_report.json"
    )
)

TEST_PREDICTIONS_PATH = os.environ.get(
    "SENTINEL_V2_TEST_PREDICTIONS",
    os.path.join(
        MODEL_DIR,
        "url_phishing_model_v2_candidate_test_predictions.csv"
    )
)

MODEL_VERSION = (
    "URL-Normalized-Redirect-Aware-Hashing-LogisticRegression-v2"
)

RANDOM_STATE = 42
TEST_SIZE = 0.20
VALIDATION_SIZE_OF_REMAINDER = 0.25

# Original dataset labels:
# 0 = Phishing
# 1 = Legitimate

PHISHING_LABEL = 0
LEGITIMATE_LABEL = 1

# Internal model labels:
# 0 = Legitimate
# 1 = Phishing


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def extract_registered_domain(url, extractor):

    value = str(url).strip()

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        value
    ):
        value = "https://" + value

    try:
        hostname = (
            urlsplit(value).hostname or ""
        ).lower().rstrip(".")

    except ValueError:
        hostname = ""

    if not hostname:
        return "invalid-" + hashlib.sha256(
            str(url).encode("utf-8")
        ).hexdigest()

    try:
        ipaddress.ip_address(hostname)
        return "ip:" + hostname

    except ValueError:
        pass

    parts = extractor(hostname)

    if parts.domain and parts.suffix:
        return (
            parts.domain + "." + parts.suffix
        ).lower()

    return hostname


def class_counts(values):

    counts = pd.Series(values).value_counts().sort_index()

    return {
        str(int(k)): int(v)
        for k, v in counts.items()
    }


def metrics_at_threshold(
    y_true,
    probabilities,
    threshold
):

    predictions = (
        probabilities >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    ).ravel()

    return {
        "threshold": float(threshold),

        "accuracy": float(
            accuracy_score(y_true, predictions)
        ),

        "precision": float(
            precision_score(
                y_true,
                predictions,
                pos_label=1,
                zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y_true,
                predictions,
                pos_label=1,
                zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y_true,
                predictions,
                pos_label=1,
                zero_division=0
            )
        ),

        "false_positive_rate": float(
            fp / (fp + tn)
        ) if (fp + tn) else 0.0,

        "false_negative_rate": float(
            fn / (fn + tp)
        ) if (fn + tp) else 0.0,

        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)]
        ],

        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp)
    }


def select_f1_threshold(y_true, probabilities):

    precision, recall, thresholds = precision_recall_curve(
        y_true,
        probabilities,
        pos_label=1
    )

    if len(thresholds) == 0:
        raise RuntimeError(
            "Could not calculate validation thresholds."
        )

    p = precision[:-1]
    r = recall[:-1]

    f1_values = np.divide(
        2 * p * r,
        p + r,
        out=np.zeros_like(p, dtype=float),
        where=(p + r) != 0
    )

    best_f1 = np.max(f1_values)

    best_indices = np.flatnonzero(
        np.isclose(
            f1_values,
            best_f1,
            rtol=1e-12,
            atol=1e-12
        )
    )

    best_index = best_indices[-1]

    return (
        float(thresholds[best_index]),
        float(f1_values[best_index])
    )


def ensure_both_classes(name, labels):

    if len(np.unique(labels)) != 2:

        raise RuntimeError(
            f"{name} does not contain both classes. "
            "Try another RANDOM_STATE or review "
            "the domain/label distribution."
        )


def safe_path(path):

    return os.path.normcase(
        os.path.abspath(path)
    )


def protect_output_paths():

    # V1 and production artifacts must never be overwritten.
    protected_paths = {
        safe_path(
            os.path.join(
                MODEL_DIR,
                "url_phishing_model.joblib"
            )
        ),

        safe_path(
            os.path.join(
                MODEL_DIR,
                "url_phishing_model_candidate.joblib"
            )
        ),

        safe_path(
            os.path.join(
                MODEL_DIR,
                "url_phishing_model_candidate_threshold.json"
            )
        ),

        safe_path(
            os.path.join(
                MODEL_DIR,
                "url_phishing_model_candidate_report.json"
            )
        ),

        safe_path(
            os.path.join(
                MODEL_DIR,
                "url_phishing_model_candidate_test_predictions.csv"
            )
        )
    }

    # All V2 output paths must be different.
    output_paths = [
        MODEL_PATH,
        THRESHOLD_PATH,
        REPORT_PATH,
        TEST_PREDICTIONS_PATH
    ]

    normalized_outputs = [
        safe_path(path)
        for path in output_paths
    ]

    if len(normalized_outputs) != len(
        set(normalized_outputs)
    ):

        raise RuntimeError(
            "V2 output paths must all be different."
        )

    # Prevent overwriting V1 or production files.
    if set(normalized_outputs).intersection(
        protected_paths
    ):

        raise RuntimeError(
            "Refusing to overwrite V1 or production artifacts."
        )

    print("V2 output-path protection passed.")


# ============================================================
# START TRAINING
# ============================================================

print("\n" + "=" * 68)
print("SENTINEL AI - V2 URL MODEL TRAINING")
print("=" * 68)

print("Dataset:", DATASET_PATH)
print("Model version:", MODEL_VERSION)

# Protect paths before starting expensive training.
protect_output_paths()

if not os.path.isfile(DATASET_PATH):

    raise FileNotFoundError(
        f"Dataset not found: {DATASET_PATH}"
    )


# ============================================================
# LOAD DATASET
# ============================================================

header = pd.read_csv(
    DATASET_PATH,
    nrows=0
)

column_lookup = {
    str(c).strip().lower(): c
    for c in header.columns
}

url_column = next(
    (
        column_lookup[k]
        for k in ("url", "website", "domain")
        if k in column_lookup
    ),
    None
)

label_column = next(
    (
        column_lookup[k]
        for k in ("label", "status", "class", "target")
        if k in column_lookup
    ),
    None
)

if url_column is None or label_column is None:

    raise ValueError(
        "Could not identify URL and label columns. "
        f"Found: {list(header.columns)}"
    )


chunks = pd.read_csv(
    DATASET_PATH,
    usecols=[url_column, label_column],
    dtype={
        url_column: "string",
        label_column: "string"
    },
    chunksize=20000,
    low_memory=True
)

df = pd.concat(
    chunks,
    ignore_index=True
)

df.columns = ["url", "label"]

print("\nLoaded rows:", len(df))


# ============================================================
# DATA CLEANING
# ============================================================

df.dropna(
    subset=["url", "label"],
    inplace=True
)

df["url"] = (
    df["url"]
    .astype(str)
    .str.strip()
)

df = df[
    df["url"] != ""
].copy()

df["label"] = pd.to_numeric(
    df["label"],
    errors="coerce"
)

df.dropna(
    subset=["label"],
    inplace=True
)

df = df[
    df["label"].isin([
        PHISHING_LABEL,
        LEGITIMATE_LABEL
    ])
].copy()

df["label"] = df["label"].astype(int)

if (
    df.empty
    or set(df["label"].unique())
    != {
        PHISHING_LABEL,
        LEGITIMATE_LABEL
    }
):

    raise ValueError(
        "Dataset must contain both original labels: "
        "0=phishing and 1=legitimate."
    )


# Remove URLs having conflicting labels.
conflict_counts = (
    df.groupby("url")["label"]
    .nunique()
)

conflicting_urls = conflict_counts[
    conflict_counts > 1
].index

conflict_count = int(
    len(conflicting_urls)
)

df = df[
    ~df["url"].isin(conflicting_urls)
].copy()


# Remove duplicate URLs.
before = len(df)

df.drop_duplicates(
    subset=["url"],
    keep="first",
    inplace=True
)

duplicates_removed = int(
    before - len(df)
)

df.reset_index(
    drop=True,
    inplace=True
)


# Convert original labels into internal labels.
# Internal 0 = Legitimate
# Internal 1 = Phishing

df["phishing_label"] = (
    df["label"] == PHISHING_LABEL
).astype(np.int8)


print("\nCleaning results:")

print(
    "Conflicting URLs removed:",
    conflict_count
)

print(
    "Duplicate URLs removed:",
    duplicates_removed
)

print(
    "Clean records:",
    len(df)
)

print("\nInternal labels:")
print("0 = Legitimate")
print("1 = Phishing")

print(
    df["phishing_label"]
    .value_counts()
    .sort_index()
    .to_string()
)


# ============================================================
# REGISTERED DOMAIN GROUPING
# ============================================================

print("\nCreating registered-domain groups...")

domain_extractor = tldextract.TLDExtract(
    suffix_list_urls=[],
    cache_dir=None
)

df["registered_domain"] = df["url"].map(
    lambda value: extract_registered_domain(
        value,
        domain_extractor
    )
)

X = df["url"].to_numpy()

y = df["phishing_label"].to_numpy(
    dtype=np.int8
)

groups = df["registered_domain"].to_numpy()


# ============================================================
# DOMAIN-AWARE TRAIN / VALIDATION / TEST SPLIT
# ============================================================

outer = GroupShuffleSplit(
    n_splits=1,
    test_size=TEST_SIZE,
    random_state=RANDOM_STATE
)

train_val_idx, test_idx = next(
    outer.split(X, y, groups)
)


inner = GroupShuffleSplit(
    n_splits=1,
    test_size=VALIDATION_SIZE_OF_REMAINDER,
    random_state=RANDOM_STATE + 1
)

train_rel_idx, val_rel_idx = next(
    inner.split(
        X[train_val_idx],
        y[train_val_idx],
        groups[train_val_idx]
    )
)

train_idx = train_val_idx[
    train_rel_idx
]

val_idx = train_val_idx[
    val_rel_idx
]


X_train = X[train_idx]
y_train = y[train_idx]

X_val = X[val_idx]
y_val = y[val_idx]

X_test = X[test_idx]
y_test = y[test_idx]


train_domains = set(groups[train_idx])
val_domains = set(groups[val_idx])
test_domains = set(groups[test_idx])


# Check for domain leakage.
if (
    train_domains & val_domains
    or train_domains & test_domains
    or val_domains & test_domains
):

    raise RuntimeError(
        "Domain leakage detected between data partitions."
    )


for name, labels in (
    ("Training", y_train),
    ("Validation", y_val),
    ("Test", y_test)
):

    ensure_both_classes(
        name,
        labels
    )


print("\nDomain-separated split:")

for name, xx, yy, dd in (
    (
        "Training",
        X_train,
        y_train,
        train_domains
    ),
    (
        "Validation",
        X_val,
        y_val,
        val_domains
    ),
    (
        "Test",
        X_test,
        y_test,
        test_domains
    )
):

    print(
        f"{name:10s}: "
        f"{len(xx):7d} URLs | "
        f"{len(dd):7d} domains | "
        f"labels {class_counts(yy)}"
    )

print("Domain overlaps: 0")


# ============================================================
# BUILD V2 FEATURE PIPELINE
# ============================================================

print("\nBuilding V2 feature pipeline...")


character_features = Pipeline([

    (
        "normalize",
        URLNormalizerV2()
    ),

    (
        "hash",
        HashingVectorizer(
            analyzer="char",
            ngram_range=(2, 5),

            n_features=int(
                os.environ.get(
                    "SENTINEL_V2_CHAR_HASH_FEATURES",
                    str(2**17)
                )
            ),

            alternate_sign=False,
            norm="l2",
            dtype=np.float32
        )
    )
])


word_features = Pipeline([

    (
        "normalize",
        URLNormalizerV2()
    ),

    (
        "hash",
        HashingVectorizer(
            analyzer="word",
            ngram_range=(1, 2),

            token_pattern=r"(?u)\b\w+\b",

            n_features=int(
                os.environ.get(
                    "SENTINEL_V2_WORD_HASH_FEATURES",
                    str(2**15)
                )
            ),

            alternate_sign=False,
            norm="l2",
            dtype=np.float32
        )
    )
])


numeric_features = Pipeline([

    (
        "extract",
        URLNumericFeaturesV2()
    ),

    (
        "scale",
        StandardScaler(
            with_mean=False
        )
    )
])


combined_features = FeatureUnion(
    [
        (
            "character_features",
            character_features
        ),

        (
            "word_features",
            word_features
        ),

        (
            "numeric_features",
            numeric_features
        )
    ],
    n_jobs=1
)


# ============================================================
# BUILD CLASSIFICATION MODEL
# ============================================================

model = Pipeline([

    (
        "features",
        combined_features
    ),

    (
        "classifier",
        LogisticRegression(
            C=2.0,
            max_iter=2000,
            class_weight="balanced",
            solver="liblinear",
            random_state=RANDOM_STATE
        )
    )
])


# ============================================================
# TRAIN V2 CANDIDATE
# ============================================================

print("\nTraining V2 candidate...")

model.fit(
    X_train,
    y_train
)


classes = list(
    model.named_steps["classifier"].classes_
)

if set(classes) != {0, 1}:

    raise RuntimeError(
        f"Unexpected model classes: {classes}"
    )

phishing_index = classes.index(1)


# ============================================================
# SELECT THRESHOLD USING VALIDATION DATA
# ============================================================

print(
    "\nSelecting threshold using validation data only..."
)

val_probabilities = model.predict_proba(
    X_val
)[:, phishing_index]


selected_threshold, validation_best_f1 = (
    select_f1_threshold(
        y_val,
        val_probabilities
    )
)


validation_metrics = metrics_at_threshold(
    y_val,
    val_probabilities,
    selected_threshold
)


print(
    f"Selected threshold: {selected_threshold:.6f}"
)

print(
    f"Validation F1: {validation_best_f1:.4f}"
)

print(
    "Validation metrics:",
    validation_metrics
)


# ============================================================
# FINAL TEST EVALUATION
# ============================================================

print(
    "\nEvaluating once on untouched test data..."
)

test_probabilities = model.predict_proba(
    X_test
)[:, phishing_index]


test_metrics = metrics_at_threshold(
    y_test,
    test_probabilities,
    selected_threshold
)


test_predictions = (
    test_probabilities >= selected_threshold
).astype(int)


test_roc_auc = float(
    roc_auc_score(
        y_test,
        test_probabilities
    )
)


print("\n" + "=" * 68)
print("V2 FINAL TEST RESULTS")
print("=" * 68)

print(
    f"Threshold: {selected_threshold:.6f}"
)

print(
    f"Accuracy:  {test_metrics['accuracy']:.4f}"
)

print(
    f"Precision: {test_metrics['precision']:.4f}"
)

print(
    f"Recall:    {test_metrics['recall']:.4f}"
)

print(
    f"F1-score:  {test_metrics['f1']:.4f}"
)

print(
    f"ROC-AUC:   {test_roc_auc:.4f}"
)

print(
    "Confusion matrix [[TN, FP], [FN, TP]]:"
)

print(
    test_metrics["confusion_matrix"]
)

print(
    classification_report(
        y_test,
        test_predictions,
        labels=[0, 1],
        target_names=[
            "Legitimate",
            "Phishing"
        ],
        zero_division=0
    )
)


# ============================================================
# PROTECT V1 AND PRODUCTION ARTIFACTS
# ============================================================

# Check again immediately before saving.
protect_output_paths()


# ============================================================
# SAVE V2 CANDIDATE ARTIFACTS
# ============================================================

print("\nSaving V2 candidate artifacts...")


# 1. Save V2 model.
joblib.dump(
    model,
    MODEL_PATH,
    compress=3
)


# 2. Save selected threshold.
threshold_data = {

    "model_version": MODEL_VERSION,

    "selected_threshold": float(
        selected_threshold
    ),

    "selection_method": (
        "maximum_phishing_f1_on_validation_set"
    ),

    "validation_best_f1": float(
        validation_best_f1
    ),

    "positive_class": 1,

    "class_convention": {
        "0": "Legitimate",
        "1": "Phishing"
    },

    "random_state": RANDOM_STATE
}


with open(
    THRESHOLD_PATH,
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        threshold_data,
        file,
        indent=4
    )


# 3. Save test predictions.
test_output = pd.DataFrame({

    "url": X_test,

    "actual_label": y_test,

    "phishing_probability": test_probabilities,

    "selected_threshold": selected_threshold,

    "predicted_label": test_predictions
})


test_output["actual_class"] = (
    test_output["actual_label"]
    .map({
        0: "Legitimate",
        1: "Phishing"
    })
)


test_output["predicted_class"] = (
    test_output["predicted_label"]
    .map({
        0: "Legitimate",
        1: "Phishing"
    })
)


test_output.to_csv(
    TEST_PREDICTIONS_PATH,
    index=False
)


# 4. Create training report.
report = {

    "model_version": MODEL_VERSION,

    "dataset_path": DATASET_PATH,

    "clean_records": int(len(df)),

    "conflicting_urls_removed": conflict_count,

    "duplicate_urls_removed": duplicates_removed,

    "split": {

        "train_records": int(len(X_train)),

        "validation_records": int(len(X_val)),

        "test_records": int(len(X_test)),

        "train_domains": len(train_domains),

        "validation_domains": len(val_domains),

        "test_domains": len(test_domains),

        "domain_overlap": 0,

        "train_internal_label_counts": class_counts(
            y_train
        ),

        "validation_internal_label_counts": class_counts(
            y_val
        ),

        "test_internal_label_counts": class_counts(
            y_test
        )
    },

    "threshold": threshold_data,

    "validation_metrics": validation_metrics,

    "test_metrics": {
        **test_metrics,
        "roc_auc": test_roc_auc
    },

    "model_path": MODEL_PATH,

    "threshold_path": THRESHOLD_PATH,

    "test_predictions_path": TEST_PREDICTIONS_PATH
}


with open(
    REPORT_PATH,
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        report,
        file,
        indent=4
    )


# ============================================================
# TRAINING COMPLETED
# ============================================================

print("\n" + "=" * 68)
print("V2 TRAINING COMPLETED")
print("=" * 68)

print("\nV2 candidate:", MODEL_PATH)

print(
    "V2 threshold:",
    THRESHOLD_PATH
)

print(
    "V2 report:",
    REPORT_PATH
)

print(
    "V2 test predictions:",
    TEST_PREDICTIONS_PATH
)

print(
    "\nV1 and production model files were protected."
)

gc.collect()
