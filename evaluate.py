"""
============================================================
PHASE 7 - Performance Evaluation & Report Generator
============================================================
File: evaluate.py
Description:
    - Loads trained model and test data
    - Computes all performance metrics
    - Generates all evaluation plots
    - Prints detailed analysis report
    - Exports metrics to CSV/JSON for your project report
============================================================
"""

import os
import json
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, roc_auc_score,
    roc_curve, precision_recall_curve, average_precision_score
)
from colorama import Fore, Style, init as colorama_init
from preprocess import load_and_preprocess, generate_synthetic_dataset, DATASET_FILE

colorama_init(autoreset=True)

MODELS_DIR  = "models"
REPORTS_DIR = "reports"
os.makedirs(REPORTS_DIR, exist_ok=True)


# ─────────────────────────────────────────────────────────────
# 1.  Metric Explainer
# ─────────────────────────────────────────────────────────────
METRIC_EXPLANATIONS = {
    "Accuracy":  "Percentage of ALL predictions that are correct.\n"
                 "  Formula: (TP + TN) / (TP + TN + FP + FN)",
    "Precision": "Of all packets flagged as attacks, how many are REAL attacks?\n"
                 "  Formula: TP / (TP + FP)   (High precision = few false alarms)",
    "Recall":    "Of all actual attacks, how many did we CATCH?\n"
                 "  Formula: TP / (TP + FN)   (High recall = few missed attacks)",
    "F1 Score":  "Harmonic mean of Precision and Recall — overall balance score.\n"
                 "  Formula: 2 × (Precision × Recall) / (Precision + Recall)",
    "AUC-ROC":   "Area Under the ROC Curve — measures discrimination ability.\n"
                 "  1.0 = perfect, 0.5 = random guess",
}


# ─────────────────────────────────────────────────────────────
# 2.  Confusion Matrix Deep Plot
# ─────────────────────────────────────────────────────────────
def plot_detailed_confusion_matrix(cm, save_path):
    tn, fp, fn, tp = cm.ravel()
    total = tn + fp + fn + tp

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor("#060b17")

    # ── Left: Heatmap
    ax1 = axes[0]
    ax1.set_facecolor("#0d1526")
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="YlOrRd",
        xticklabels=["Normal", "Attack"],
        yticklabels=["Normal", "Attack"],
        ax=ax1, linewidths=0.5,
        annot_kws={"size": 20, "weight": "bold", "color": "white"},
        cbar_kws={"shrink": 0.8}
    )
    ax1.set_title("Confusion Matrix", color="white", fontsize=14, fontweight="bold", pad=12)
    ax1.set_ylabel("Actual Label",    color="#94a3b8", fontsize=11)
    ax1.set_xlabel("Predicted Label", color="#94a3b8", fontsize=11)
    ax1.tick_params(colors="white")

    # ── Right: Metrics from CM
    ax2 = axes[1]
    ax2.set_facecolor("#0d1526")
    ax2.set_xlim(0, 1); ax2.set_ylim(-0.5, 3.5)
    ax2.axis("off")

    prec = tp / (tp + fp) if (tp + fp) > 0 else 0
    rec  = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1   = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
    acc  = (tp + tn) / total if total > 0 else 0
    fpr  = fp / (fp + tn) if (fp + tn) > 0 else 0

    entries = [
        ("True Positives (TP)",  f"{tp:,}",  "#10b981"),
        ("True Negatives (TN)",  f"{tn:,}",  "#10b981"),
        ("False Positives (FP)", f"{fp:,}",  "#ef4444"),
        ("False Negatives (FN)", f"{fn:,}",  "#f59e0b"),
        ("", "", ""),
        ("Accuracy",             f"{acc:.4f}", "#3b82f6"),
        ("Precision",            f"{prec:.4f}","#8b5cf6"),
        ("Recall / TPR",         f"{rec:.4f}", "#06b6d4"),
        ("F1 Score",             f"{f1:.4f}",  "#f59e0b"),
        ("False Positive Rate",  f"{fpr:.4f}", "#ef4444"),
    ]

    for i, (label, value, color) in enumerate(entries):
        if not label: continue
        ax2.text(0.02, i * 0.32, label, color="#94a3b8", fontsize=10, va="center")
        ax2.text(0.98, i * 0.32, value, color=color,    fontsize=13,
                 fontweight="bold", ha="right", va="center")

    ax2.set_title("Derived Metrics", color="white", fontsize=14, fontweight="bold", pad=12)

    plt.suptitle("Model Evaluation — Confusion Matrix Analysis",
                 color="white", fontsize=15, fontweight="bold", y=1.02)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    plt.close()
    print(f"[PLOT] Detailed confusion matrix → {save_path}")


# ─────────────────────────────────────────────────────────────
# 3.  Precision-Recall Curve
# ─────────────────────────────────────────────────────────────
def plot_precision_recall(model, X_test, y_test, save_path):
    if not hasattr(model, "predict_proba"):
        return
    y_prob = model.predict_proba(X_test)[:, 1]
    prec, rec, _ = precision_recall_curve(y_test, y_prob)
    ap = average_precision_score(y_test, y_prob)

    fig, ax = plt.subplots(figsize=(8, 6))
    fig.patch.set_facecolor("#060b17")
    ax.set_facecolor("#0d1526")

    ax.plot(rec, prec, color="#3b82f6", lw=2.5, label=f"AP = {ap:.3f}")
    ax.fill_between(rec, prec, alpha=0.15, color="#3b82f6")
    ax.axhline(y_test.mean(), color="#ef4444", linestyle="--", lw=1.5,
               label=f"Baseline (class balance = {y_test.mean():.2f})")

    ax.set_xlim([0, 1]); ax.set_ylim([0, 1.05])
    ax.set_xlabel("Recall",    color="#94a3b8", fontsize=12)
    ax.set_ylabel("Precision", color="#94a3b8", fontsize=12)
    ax.set_title("Precision-Recall Curve", color="white", fontsize=14, fontweight="bold")
    ax.legend(fontsize=10)
    ax.grid(alpha=0.2, color="#94a3b8")
    ax.tick_params(colors="#94a3b8")
    for spine in ax.spines.values(): spine.set_color("#1e3050")

    plt.tight_layout()
    plt.savefig(save_path, dpi=150, facecolor=fig.get_facecolor())
    plt.close()
    print(f"[PLOT] Precision-Recall curve → {save_path}")


# ─────────────────────────────────────────────────────────────
# 4.  Dark-Theme Metrics Bar Chart
# ─────────────────────────────────────────────────────────────
def plot_metrics_bar(metrics: dict, save_path: str):
    labels = list(metrics.keys())
    values = list(metrics.values())
    colors = ["#3b82f6", "#8b5cf6", "#06b6d4", "#f59e0b", "#10b981"]

    fig, ax = plt.subplots(figsize=(9, 5))
    fig.patch.set_facecolor("#060b17")
    ax.set_facecolor("#0d1526")

    bars = ax.barh(labels, values, color=colors[:len(labels)], edgecolor="#060b17",
                   linewidth=1.5, height=0.5)

    for bar, val in zip(bars, values):
        ax.text(min(val + 0.01, 0.98), bar.get_y() + bar.get_height() / 2,
                f"{val:.4f}", va="center", color="white", fontsize=11, fontweight="bold")

    ax.set_xlim(0, 1.15)
    ax.set_xlabel("Score", color="#94a3b8", fontsize=11)
    ax.set_title("Performance Metrics Summary", color="white", fontsize=14, fontweight="bold")
    ax.tick_params(colors="#94a3b8")
    ax.grid(axis="x", alpha=0.2, color="#94a3b8")
    for spine in ax.spines.values(): spine.set_color("#1e3050")
    ax.axvline(1.0, color="#94a3b8", linestyle="--", alpha=0.4, lw=1)

    plt.tight_layout()
    plt.savefig(save_path, dpi=150, facecolor=fig.get_facecolor())
    plt.close()
    print(f"[PLOT] Metrics bar chart → {save_path}")


# ─────────────────────────────────────────────────────────────
# 5.  Main Evaluation Runner
# ─────────────────────────────────────────────────────────────
def evaluate():
    print(Fore.CYAN + "\n" + "═"*60)
    print("  Performance Evaluation Report")
    print("═"*60 + Style.RESET_ALL)

    # ── Load model
    model_path = os.path.join(MODELS_DIR, "ddos_model.pkl")
    if not os.path.exists(model_path):
        print(Fore.RED + "[ERROR] No trained model found. Run train.py first!" + Style.RESET_ALL)
        return

    model  = joblib.load(model_path)
    meta   = joblib.load(os.path.join(MODELS_DIR, "model_meta.pkl"))
    print(f"\n[INFO] Loaded model  : {meta['name']}")
    print(f"[INFO] Stored Acc    : {meta['accuracy']:.4f}")
    print(f"[INFO] Stored F1     : {meta['f1']:.4f}")

    # ── Load / generate data
    if not os.path.exists(DATASET_FILE):
        generate_synthetic_dataset()
    _, X_test, _, y_test, scaler, features = load_and_preprocess()

    # ── Predict
    y_pred = model.predict(X_test)
    if hasattr(model, "predict_proba"):
        y_prob = model.predict_proba(X_test)[:, 1]
    else:
        y_prob = None

    # ── Metrics
    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec  = recall_score(y_test, y_pred, zero_division=0)
    f1   = f1_score(y_test, y_pred, zero_division=0)
    auc  = roc_auc_score(y_test, y_prob) if y_prob is not None else None
    cm   = confusion_matrix(y_test, y_pred)

    metrics = {
        "Accuracy":  round(acc,  4),
        "Precision": round(prec, 4),
        "Recall":    round(rec,  4),
        "F1 Score":  round(f1,   4),
    }
    if auc: metrics["AUC-ROC"] = round(auc, 4)

    # ── Print metrics with explanations
    print(f"\n{'═'*60}")
    print(f"  {'METRIC':<15} {'SCORE':>8}   INTERPRETATION")
    print(f"{'═'*60}")
    for name, val in metrics.items():
        color = Fore.GREEN if val >= 0.95 else (Fore.YELLOW if val >= 0.85 else Fore.RED)
        grade = "Excellent" if val >= 0.95 else ("Good" if val >= 0.85 else "Fair")
        print(f"  {color}{name:<15}{Style.RESET_ALL} {val:>8.4f}   {grade}")

    print(f"\n{'─'*60}")
    print("\n[REPORT] Classification Report (Detailed):")
    print(classification_report(y_test, y_pred,
                                 target_names=["Normal Traffic", "Attack Traffic"],
                                 digits=4))

    # ── Metric explanations
    print(f"\n{'─'*60}")
    print("  METRIC EXPLANATIONS:")
    print(f"{'─'*60}")
    for m, exp in METRIC_EXPLANATIONS.items():
        if m in metrics or m == "AUC-ROC":
            print(f"\n  📌 {m}:")
            for line in exp.split("\n"):
                print(f"     {line}")

    # ── Generate all plots
    print(f"\n{'─'*60}")
    print(Fore.CYAN + "  Generating evaluation plots..." + Style.RESET_ALL)

    plot_detailed_confusion_matrix(cm, os.path.join(REPORTS_DIR, "confusion_matrix_detailed.png"))
    plot_metrics_bar(metrics,          os.path.join(REPORTS_DIR, "metrics_summary.png"))

    if y_prob is not None:
        plot_precision_recall(model, X_test, y_test,
                              os.path.join(REPORTS_DIR, "precision_recall_curve.png"))

    # ── Save JSON report
    report = {
        "model":   meta["name"],
        "metrics": metrics,
        "confusion_matrix": {
            "TN": int(cm[0][0]), "FP": int(cm[0][1]),
            "FN": int(cm[1][0]), "TP": int(cm[1][1]),
        },
        "test_samples": len(y_test),
        "attack_samples": int(y_test.sum()),
        "normal_samples": int((y_test == 0).sum()),
    }
    report_path = os.path.join(REPORTS_DIR, "evaluation_report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n[INFO] JSON report saved → {report_path}")
    print(Fore.GREEN + "\n✅ Evaluation complete! All reports in 'reports/' folder.\n" + Style.RESET_ALL)


if __name__ == "__main__":
    evaluate()
