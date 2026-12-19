import json
from typing import Any
import joblib
import numpy as np

from ml.preprocessing.prepare_dataset import FEATURE_COLUMNS, RISKY_PORTS
from ml.training.train_isolation_forest import (
    EVALUATION_DISCLAIMER,
    METADATA_PATH,
    MODEL_PATH,
    train_and_evaluate,
)

_CACHED_PIPELINE = None


def get_model_pipeline():
    global _CACHED_PIPELINE
    if not MODEL_PATH.exists():
        train_and_evaluate()
    if _CACHED_PIPELINE is None:
        _CACHED_PIPELINE = joblib.load(MODEL_PATH)
    return _CACHED_PIPELINE


def reload_model_pipeline():
    global _CACHED_PIPELINE
    _CACHED_PIPELINE = joblib.load(MODEL_PATH)
    return _CACHED_PIPELINE


def get_model_metadata() -> dict:
    if not METADATA_PATH.exists():
        return train_and_evaluate()
    with open(METADATA_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_features_from_flow(flow: dict[str, Any]) -> list[float]:
    duration_ms = float(flow.get("duration_ms") or 0.0)
    bytes_tx = float(flow.get("bytes_transferred") or 0.0)
    packets = max(float(flow.get("packet_count") or 1.0), 1.0)
    dst_port = int(flow.get("destination_port") or flow.get("dst_port") or 0)
    direction = str(flow.get("direction") or "internal").lower()
    status = str(flow.get("status") or "allowed").lower()

    is_outbound = 1.0 if (direction == "outbound" or flow.get("is_outbound") == 1) else 0.0
    bytes_per_packet = bytes_tx / packets
    is_risky_port = 1.0 if dst_port in RISKY_PORTS else 0.0
    is_failed = 1.0 if status in ("failed", "rejected", "blocked", "flagged") else 0.0

    return [
        duration_ms,
        bytes_tx,
        packets,
        float(dst_port),
        is_outbound,
        bytes_per_packet,
        is_risky_port,
        is_failed,
    ]


def predict_flows(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not flows:
        return []

    pipeline = get_model_pipeline()
    matrix = np.array([extract_features_from_flow(f) for f in flows], dtype=float)
    raw_preds = pipeline.predict(matrix)  # -1 anomaly, 1 normal
    # IsolationForest decision_function: positive=normal, negative=anomaly.
    decision = pipeline.decision_function(matrix)

    results = []
    for idx, flow in enumerate(flows):
        # Smooth sigmoid normalization of -decision_function into [0, 1]
        raw_anom = float(-decision[idx])
        norm_score = float(1.0 / (1.0 + np.exp(-raw_anom * 6.0)))
        is_anomaly = bool(raw_preds[idx] == -1)

        results.append(
            {
                "index": idx,
                "is_anomaly": is_anomaly,
                "anomaly_score": round(norm_score, 4),
                "raw_decision": round(float(decision[idx]), 4),
                "features_used": dict(zip(FEATURE_COLUMNS, [round(float(x), 2) for x in matrix[idx]])),
                "interpretation": (
                    "Statistically unusual flow relative to baseline; correlate with rules or verify owner."
                    if is_anomaly
                    else "Within expected baseline traffic distribution."
                ),
                "disclaimer": EVALUATION_DISCLAIMER,
            }
        )
    return results
