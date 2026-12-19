import json
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.preprocessing.prepare_dataset import FEATURE_COLUMNS, load_and_clean_dataset

ML_DIR = Path(__file__).resolve().parents[1]
SAVED_MODELS_DIR = ML_DIR / "saved_models"
SAVED_MODELS_DIR.mkdir(parents=True, exist_ok=True)

MODEL_PATH = SAVED_MODELS_DIR / "isolation_forest.joblib"
METADATA_PATH = SAVED_MODELS_DIR / "model_metadata.json"

EVALUATION_DISCLAIMER = (
    "Isolation Forest measures statistical deviation from baseline traffic. "
    "A high anomaly score indicates unusual behaviour that warrants correlation or analyst review; "
    "it does not independently prove a cyberattack."
)


def train_and_evaluate(contamination: float = 0.13, random_state: int = 42) -> dict:
    df, dataset_name = load_and_clean_dataset()

    X = df[FEATURE_COLUMNS].values
    y = df["label"].astype(int).values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=random_state, stratify=y
    )

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(
                    n_estimators=150,
                    contamination=contamination,
                    max_samples="auto",
                    random_state=random_state,
                ),
            ),
        ]
    )

    # Unsupervised fit on training features only (labels are NOT passed to fit)
    pipeline.fit(X_train)

    # Evaluate on held-out test set
    raw_preds = pipeline.predict(X_test)  # -1 = anomaly, 1 = normal
    y_pred = np.where(raw_preds == -1, 1, 0)

    # decision_function: lower/negative = more anomalous -> negate for anomaly score
    raw_scores = -pipeline.decision_function(X_test)

    precision = float(precision_score(y_test, y_pred, zero_division=0))
    recall = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    roc_auc = float(roc_auc_score(y_test, raw_scores)) if len(np.unique(y_test)) > 1 else None

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))

    joblib.dump(pipeline, MODEL_PATH)

    metadata = {
        "model_name": "IsolationForest_FlowAnomaly_v1",
        "dataset_name": dataset_name,
        "sample_count": int(len(df)),
        "train_count": int(len(X_train)),
        "test_count": int(len(X_test)),
        "feature_count": len(FEATURE_COLUMNS),
        "features": FEATURE_COLUMNS,
        "contamination": contamination,
        "precision_score": round(precision, 4),
        "recall_score": round(recall, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "model_path": str(MODEL_PATH),
        "evaluation_notes": EVALUATION_DISCLAIMER,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    with open(METADATA_PATH, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    return metadata


if __name__ == "__main__":
    result = train_and_evaluate()
    print(json.dumps(result, indent=2))
