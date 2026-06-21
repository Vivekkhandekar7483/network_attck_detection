"""
============================================================
PHASE 5.2 - Model Training, Evaluation & Saving
============================================================
File: train.py
Description:
    - Loads preprocessed data
    - Trains multiple ML classifiers
    - Evaluates with metrics (Accuracy, Precision, Recall, F1)
    - Plots Confusion Matrix & ROC Curve
    - Saves the best model (Random Forest by default)
    - Generates performance comparison table
============================================================
"""

import os
import time
import warnings
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")          # non-interactive backend for saving plots
import matplotlib.pyplot as plt
import seaborn as sns
from colorama import Fore, Style, init as colorama_init

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, roc_auc_score, roc_curve
)

# XGBoost (optional, graceful fallback)
try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

from preprocess import load_and_preprocess, generate_synthetic_dataset, DATASET_FILE

warnings.filterwarnings("ignore")
colorama_init(autoreset=True)

MODELS_DIR  = "models"
REPORTS_DIR = "reports"
os.makedirs(MODELS_DIR,  exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# ─────────────────────────────────────────────────────────────
# 1.  Model Definitions
# ─────────────────────────────────────────────────────────────
def get_models():
    models = {
        "Random Forest":      RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        "Decision Tree":      DecisionTreeClassifier(max_depth=15, random_state=42),
        "Logistic Regression":LogisticRegression(max_iter=1000, random_state=42, n_jobs=-1),
        "KNN":                KNeighborsClassifier(n_neighbors=5, n_jobs=-1),
    }
    if HAS_XGBOOST:
        models["XGBoost"] = XGBClassifier(
            n_estimators=100, use_label_encoder=False,
            eval_metric="logloss", random_state=42, n_jobs=-1
        )
    return models


# ─────────────────────────────────────────────────────────────
# 2.  Train & Evaluate All Models
# ─────────────────────────────────────────────────────────────
def train_and_evaluate(X_train, X_test, y_train, y_test):
    models   = get_models()
    results  = []

    print(f"\n{'='*65}")
    print(f"  {'MODEL':<25} {'ACC':>7} {'PREC':>7} {'REC':>7} {'F1':>7} {'TIME':>8}")
    print(f"{'='*65}")

    for name, model in models.items():
        t0 = time.time()
        model.fit(X_train, y_train)
        elapsed = time.time() - t0

        y_pred = model.predict(X_test)
        acc  = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec  = recall_score(y_test, y_pred, zero_division=0)
        f1   = f1_score(y_test, y_pred, zero_division=0)

        color = Fore.GREEN if f1 >= 0.95 else (Fore.YELLOW if f1 >= 0.85 else Fore.RED)
        print(f"  {color}{name:<25}{Style.RESET_ALL} "
              f"{acc:>7.4f} {prec:>7.4f} {rec:>7.4f} {f1:>7.4f} {elapsed:>7.2f}s")

        results.append({
            "Model":     name,
            "Accuracy":  round(acc,  4),
            "Precision": round(prec, 4),
            "Recall":    round(rec,  4),
            "F1 Score":  round(f1,   4),
            "Train Time":round(elapsed, 2),
            "Object":    model,
        })

    print(f"{'='*65}\n")
    return results


# ─────────────────────────────────────────────────────────────
# 3.  Plot Confusion Matrix
# ─────────────────────────────────────────────────────────────
def plot_confusion_matrix(y_test, y_pred, model_name: str, save_path: str):
    cm = confusion_matrix(y_test, y_pred)
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=["Normal", "Attack"],
        yticklabels=["Normal", "Attack"],
        ax=ax
    )
    ax.set_title(f"Confusion Matrix — {model_name}", fontsize=14, fontweight="bold")
    ax.set_ylabel("Actual Label",    fontsize=12)
    ax.set_xlabel("Predicted Label", fontsize=12)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"[PLOT] Confusion matrix saved → {save_path}")


# ─────────────────────────────────────────────────────────────
# 4.  Plot ROC Curve
# ─────────────────────────────────────────────────────────────
def plot_roc_curve(models_results, X_test, y_test, save_path: str):
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.plot([0, 1], [0, 1], "k--", lw=1.5, label="Random Classifier (AUC=0.50)")

    colors = ["#e63946", "#457b9d", "#2a9d8f", "#e9c46a", "#f4a261"]
    for i, res in enumerate(models_results):
        model = res["Object"]
        if hasattr(model, "predict_proba"):
            y_prob = model.predict_proba(X_test)[:, 1]
        else:
            y_prob = model.decision_function(X_test)

        fpr, tpr, _ = roc_curve(y_test, y_prob)
        auc = roc_auc_score(y_test, y_prob)
        ax.plot(fpr, tpr, color=colors[i % len(colors)],
                lw=2, label=f"{res['Model']} (AUC={auc:.3f})")

    ax.set_xlim([0, 1]); ax.set_ylim([0, 1.02])
    ax.set_xlabel("False Positive Rate", fontsize=12)
    ax.set_ylabel("True Positive Rate",  fontsize=12)
    ax.set_title("ROC Curves — All Models", fontsize=14, fontweight="bold")
    ax.legend(loc="lower right", fontsize=9)
    ax.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"[PLOT] ROC curve saved → {save_path}")


# ─────────────────────────────────────────────────────────────
# 5.  Plot Model Comparison Bar Chart
# ─────────────────────────────────────────────────────────────
def plot_model_comparison(results, save_path: str):
    df = pd.DataFrame([{k: v for k, v in r.items() if k != "Object"} for r in results])
    metrics = ["Accuracy", "Precision", "Recall", "F1 Score"]
    x = np.arange(len(df))
    width = 0.2
    palette = ["#e63946", "#457b9d", "#2a9d8f", "#e9c46a"]

    fig, ax = plt.subplots(figsize=(12, 6))
    for i, metric in enumerate(metrics):
        bars = ax.bar(x + i * width, df[metric], width,
                      label=metric, color=palette[i], alpha=0.85, edgecolor="white")
        for bar in bars:
            ax.text(bar.get_x() + bar.get_width()/2,
                    bar.get_height() + 0.005,
                    f"{bar.get_height():.3f}",
                    ha="center", va="bottom", fontsize=7.5, fontweight="bold")

    ax.set_xticks(x + width * 1.5)
    ax.set_xticklabels(df["Model"], rotation=15, ha="right")
    ax.set_ylim(0.5, 1.08)
    ax.set_ylabel("Score", fontsize=12)
    ax.set_title("Model Performance Comparison", fontsize=14, fontweight="bold")
    ax.legend(loc="lower right")
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"[PLOT] Model comparison saved → {save_path}")


# ─────────────────────────────────────────────────────────────
# 6.  Feature Importance Plot (Random Forest)
# ─────────────────────────────────────────────────────────────
def plot_feature_importance(model, feature_names: list, save_path: str, top_n: int = 20):
    importances = model.feature_importances_
    indices     = np.argsort(importances)[::-1][:top_n]
    top_features = [feature_names[i] for i in indices]
    top_values   = importances[indices]

    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.barh(top_features[::-1], top_values[::-1],
                   color=plt.cm.RdYlGn(np.linspace(0.3, 0.9, top_n)))
    ax.set_xlabel("Importance Score", fontsize=12)
    ax.set_title(f"Top {top_n} Feature Importances — Random Forest",
                 fontsize=14, fontweight="bold")
    ax.grid(axis="x", alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"[PLOT] Feature importance saved → {save_path}")


# ─────────────────────────────────────────────────────────────
# 7.  Save Best Model
# ─────────────────────────────────────────────────────────────
def save_best_model(results, preferred="Random Forest"):
    # Try to pick preferred model, otherwise use best F1
    best = next((r for r in results if r["Model"] == preferred), None)
    if best is None:
        best = max(results, key=lambda r: r["F1 Score"])

    model_path = os.path.join(MODELS_DIR, "ddos_model.pkl")
    meta_path  = os.path.join(MODELS_DIR, "model_meta.pkl")

    joblib.dump(best["Object"], model_path)
    joblib.dump({
        "name":      best["Model"],
        "accuracy":  best["Accuracy"],
        "f1":        best["F1 Score"],
    }, meta_path)

    print(f"\n✅ Best model saved → {model_path}")
    print(f"   Model : {best['Model']}")
    print(f"   F1    : {best['F1 Score']:.4f}")
    print(f"   Acc   : {best['Accuracy']:.4f}")
    return best


# ─────────────────────────────────────────────────────────────
# 8.  Entry Point
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print(Fore.CYAN + "\n" + "="*65)
    print(" ML-Based DDoS Detection — Model Training Pipeline")
    print("="*65 + Style.RESET_ALL)

    # ── Generate synthetic data if none exists
    if not os.path.exists(DATASET_FILE):
        generate_synthetic_dataset()

    # ── Preprocess
    X_train, X_test, y_train, y_test, scaler, features = load_and_preprocess()

    # ── Train & Evaluate
    print(Fore.YELLOW + "\n[PHASE] Training all models...\n" + Style.RESET_ALL)
    results = train_and_evaluate(X_train, X_test, y_train, y_test)

    # ── Identify best model
    best = save_best_model(results, preferred="Random Forest")
    best_model = best["Object"]
    y_pred_best = best_model.predict(X_test)

    # ── Classification Report
    print("\n[REPORT] Detailed Classification Report:")
    print(classification_report(y_test, y_pred_best,
                                 target_names=["Normal Traffic", "Attack Traffic"]))

    # ── Plots
    print(Fore.CYAN + "\n[PHASE] Generating evaluation plots..." + Style.RESET_ALL)
    plot_confusion_matrix(
        y_test, y_pred_best,
        best["Model"],
        os.path.join(REPORTS_DIR, "confusion_matrix.png")
    )
    plot_roc_curve(
        results, X_test, y_test,
        os.path.join(REPORTS_DIR, "roc_curve.png")
    )
    plot_model_comparison(
        results,
        os.path.join(REPORTS_DIR, "model_comparison.png")
    )
    if hasattr(best_model, "feature_importances_"):
        plot_feature_importance(
            best_model, features,
            os.path.join(REPORTS_DIR, "feature_importance.png")
        )

    # ── Save comparison table as CSV
    df_results = pd.DataFrame([
        {k: v for k, v in r.items() if k != "Object"} for r in results
    ])
    df_results.to_csv(os.path.join(REPORTS_DIR, "model_comparison.csv"), index=False)
    print(f"\n[INFO] Comparison table saved → reports/model_comparison.csv")

    print(Fore.GREEN + "\n✅ Training pipeline complete! Check 'reports/' for all plots.\n" + Style.RESET_ALL)
