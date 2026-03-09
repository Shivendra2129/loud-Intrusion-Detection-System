"""
Train IDS Model — trains an XGBoost classifier on the NSL-KDD dataset locally.

Usage:
    pip install -r requirements.txt
    python train_model.py

Output:
    - model/ids_model.pkl      (trained model)
    - model/scaler.pkl         (feature scaler)
    - model/config.json        (feature names + threshold)
    - model/metrics.json       (accuracy, precision, recall, F1)
"""
import os
import json
import numpy as np
import pandas as pd
import joblib

from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)
from xgboost import XGBClassifier

from dataset_loader import load_and_preprocess

MODEL_DIR = os.path.join(os.path.dirname(__file__), 'model')


def main():
    print("=" * 60)
    print("  Cloud IDS — Model Training (Local)")
    print("=" * 60)

    # ─── 1. Load Data ──────────────────────────────────────────
    print("\n📥 Loading NSL-KDD dataset...")
    X_train, X_test, y_train, y_test, feature_cols = load_and_preprocess()

    # ─── 2. Scale Features ─────────────────────────────────────
    print("\n⚙️  Scaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # ─── 3. Train XGBoost ──────────────────────────────────────
    print("\n🚀 Training XGBoost classifier...")
    model = XGBClassifier(
        n_estimators=100,
        max_depth=5,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective='binary:logistic',
        eval_metric='logloss',
        random_state=42,
        n_jobs=-1,
    )

    model.fit(
        X_train_scaled, y_train,
        eval_set=[(X_test_scaled, y_test)],
        verbose=True,
    )

    # ─── 4. Evaluate ───────────────────────────────────────────
    print("\n📊 Evaluating model...")
    y_pred = model.predict(X_test_scaled)
    y_proba = model.predict_proba(X_test_scaled)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_proba)
    cm = confusion_matrix(y_test, y_pred)

    print("\n" + "=" * 60)
    print("  RESULTS")
    print("=" * 60)
    print(f"  Accuracy:  {accuracy:.4f}  ({accuracy * 100:.1f}%)")
    print(f"  Precision: {precision:.4f}")
    print(f"  Recall:    {recall:.4f}")
    print(f"  F1 Score:  {f1:.4f}")
    print(f"  AUC-ROC:   {auc:.4f}")
    print(f"\n  Confusion Matrix:")
    print(f"    TN={cm[0][0]:6d}  FP={cm[0][1]:6d}")
    print(f"    FN={cm[1][0]:6d}  TP={cm[1][1]:6d}")
    print("\n" + classification_report(y_test, y_pred, target_names=['Normal', 'Attack']))

    # ─── 5. Feature Importance ─────────────────────────────────
    importance = model.feature_importances_
    top_features = sorted(
        zip(feature_cols, importance),
        key=lambda x: x[1],
        reverse=True,
    )[:15]

    print("  Top 15 Important Features:")
    for name, score in top_features:
        bar = '█' * int(score * 100)
        print(f"    {name:35s} {score:.4f}  {bar}")

    # ─── 6. Save Model ────────────────────────────────────────
    os.makedirs(MODEL_DIR, exist_ok=True)

    model_path = os.path.join(MODEL_DIR, 'ids_model.pkl')
    scaler_path = os.path.join(MODEL_DIR, 'scaler.pkl')
    config_path = os.path.join(MODEL_DIR, 'config.json')
    metrics_path = os.path.join(MODEL_DIR, 'metrics.json')

    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)

    config = {
        'feature_columns': feature_cols,
        'threshold': 0.5,
        'model_type': 'XGBClassifier',
        'n_features': len(feature_cols),
    }
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2)

    metrics = {
        'accuracy': round(accuracy, 4),
        'precision': round(precision, 4),
        'recall': round(recall, 4),
        'f1_score': round(f1, 4),
        'auc_roc': round(auc, 4),
        'confusion_matrix': {
            'TN': int(cm[0][0]), 'FP': int(cm[0][1]),
            'FN': int(cm[1][0]), 'TP': int(cm[1][1]),
        },
        'top_features': {name: round(float(score), 4) for name, score in top_features},
    }
    with open(metrics_path, 'w') as f:
        json.dump(metrics, f, indent=2)

    print(f"\n✅ Model saved to {MODEL_DIR}/")
    print(f"   - ids_model.pkl  ({os.path.getsize(model_path) / 1024:.0f} KB)")
    print(f"   - scaler.pkl     ({os.path.getsize(scaler_path) / 1024:.0f} KB)")
    print(f"   - config.json")
    print(f"   - metrics.json")
    print(f"\n🎓 Next step: python ../deploy/upload_model.py")


if __name__ == '__main__':
    main()
