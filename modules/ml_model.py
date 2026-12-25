
from pathlib import Path
from functools import lru_cache

import joblib
import numpy as np
import pandas as pd


MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "cicids2017_model.joblib"


def predict_activity(failed_attempts, successful_attempts):
    """
    Simple rule-based login classification.
    This is not a trained machine learning prediction.
    """
    if failed_attempts >= 5:
        return "SUSPICIOUS"

    if failed_attempts >= 3 and successful_attempts == 0:
        return "SUSPICIOUS"

    return "NORMAL"


@lru_cache(maxsize=1)
def load_network_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Trained model not found: {MODEL_PATH}"
        )

    saved = joblib.load(MODEL_PATH)

    return (
        saved["model"],
        saved["feature_columns"],
        saved["classes"]
    )


def predict_network_traffic(data):
    model, feature_columns, classes = load_network_model()

    if not isinstance(data, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    df = data.copy()
    df.columns = df.columns.astype(str).str.strip()

    actual_labels = None

    if "Label" in df.columns:
        actual_labels = df["Label"].astype(str).str.strip()

    missing = [
        column for column in feature_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Dataset is missing {len(missing)} required features. "
            f"Missing examples: {missing[:5]}"
        )

    features = df[feature_columns].copy()

    features = features.apply(
        pd.to_numeric,
        errors="coerce"
    )

    features = features.replace(
        [np.inf, -np.inf],
        np.nan
    )

    predictions = model.predict(features)

    probabilities = model.predict_proba(features)

    confidence = probabilities.max(axis=1) * 100

    results = pd.DataFrame({
        "Predicted Attack": predictions,
        "Confidence (%)": confidence.round(2)
    })

    if actual_labels is not None:
        results.insert(
            0,
            "Actual Label",
            actual_labels.values
        )

    return results
