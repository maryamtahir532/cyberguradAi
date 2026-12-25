
from pathlib import Path
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

DATA_FOLDER = Path("data/cicids2017")
MODEL_FOLDER = Path("models")
MODEL_PATH = MODEL_FOLDER / "cicids2017_model.joblib"

print("Loading original cybersecurity datasets...")

files = list(DATA_FOLDER.glob("*.csv"))

if not files:
    raise FileNotFoundError("No CSV files found in data/cicids2017")

all_data = []

for file in files:
    print("Reading:", file.name)

    df = pd.read_csv(file, encoding="latin1", low_memory=False)
    df.columns = df.columns.str.strip()

    if "Label" not in df.columns:
        print("Skipping file: Label column missing")
        continue

    df["Label"] = df["Label"].astype(str).str.strip()
    all_data.append(df)

if not all_data:
    raise ValueError("No valid dataset files found.")

data = pd.concat(all_data, ignore_index=True)

data = data.replace([np.inf, -np.inf], np.nan)
data = data.dropna(subset=["Label"])

print("\nOriginal records:", len(data))
print("\nOriginal attack distribution:")
print(data["Label"].value_counts())

print("\nSelecting balanced training records...")

parts = []

for label, group in data.groupby("Label"):
    selected = group.sample(
        n=min(len(group), 30000),
        random_state=42
    )
    parts.append(selected)

data = pd.concat(parts, ignore_index=True)
data = data.sample(frac=1, random_state=42).reset_index(drop=True)

X = data.drop(columns=["Label"])
y = data["Label"]

X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)

valid_columns = X.columns[X.notna().any()]
X = X[valid_columns]

print("\nTraining records:", len(X))
print("Features:", len(X.columns))
print("\nSelected classes:")
print(y.value_counts())

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining Random Forest model...")

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        max_depth=18,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    ))
])

model.fit(X_train, y_train)

print("\nTesting model...")

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n========== MODEL RESULTS ==========")
print("Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

MODEL_FOLDER.mkdir(exist_ok=True)

joblib.dump({
    "model": model,
    "feature_columns": list(X.columns),
    "classes": list(model.classes_)
}, MODEL_PATH)

print("\nModel successfully saved!")
print("Location:", MODEL_PATH)
