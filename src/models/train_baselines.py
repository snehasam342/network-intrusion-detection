import json
import time
from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier


PROCESSED_DATA_PATH = Path("data") / "processed" / "cicids2017_processed.npz"
ARTIFACTS_DIR = Path("artifacts")
PLOTS_DIR = ARTIFACTS_DIR / "plots"
METADATA_PATH = ARTIFACTS_DIR / "feature_metadata.json"
MAX_TRAIN_SAMPLES = 300_000


def load_processed_splits() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """Load the Day 3 preprocessed train/test splits and class names."""
    if not PROCESSED_DATA_PATH.exists():
        raise FileNotFoundError(
            f"Missing '{PROCESSED_DATA_PATH}'. Run 'python -m src.preprocessing.preprocess' first."
        )

    data = np.load(PROCESSED_DATA_PATH)
    X_train = data["X_train"]
    X_test = data["X_test"]
    y_train = data["y_train"]
    y_test = data["y_test"]

    metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    class_mapping = metadata["class_mapping"]
    class_names = [class_mapping[str(i)] for i in range(len(class_mapping))]

    return X_train, X_test, y_train, y_test, class_names


def get_baseline_models() -> dict[str, tuple[str, object]]:
    """Instantiate the three required Day 4 baseline classifiers with progress output."""
    return {
        "Logistic Regression": (
            "logistic_regression_baseline.joblib",
            LogisticRegression(max_iter=200, tol=1e-3, verbose=1, random_state=42),
        ),
        "Decision Tree": (
            "decision_tree_baseline.joblib",
            DecisionTreeClassifier(max_depth=20, random_state=42),
        ),
        "Random Forest": (
            "random_forest_baseline.joblib",
            RandomForestClassifier(
                n_estimators=50,
                max_depth=20,
                n_jobs=-1,
                verbose=1,
                random_state=42,
            ),
        ),
    }


def save_confusion_matrix(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
    model_name: str,
    output_path: Path,
) -> None:
    """Plot and save a row-normalized 15-class confusion matrix heatmap."""
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names))))
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm.astype(np.float64), row_sums, where=row_sums != 0) * 100.0

    plt.figure(figsize=(14, 11))
    sns.heatmap(
        cm_norm,
        annot=True,
        fmt=".1f",
        cmap="Blues",
        xticklabels=class_names,
        yticklabels=class_names,
        cbar_kws={"label": "Row Recall (%)"},
    )
    plt.title(f"Normalized Confusion Matrix (%) — {model_name}", fontsize=13, fontweight="bold")
    plt.xlabel("Predicted Traffic Class")
    plt.ylabel("Actual Traffic Class")
    plt.xticks(rotation=45, ha="right", fontsize=8)
    plt.yticks(rotation=0, fontsize=8)
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def train_and_evaluate_baselines() -> dict:
    """Train all baseline models, record actual metrics, save artifacts and plots."""
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 84)
    print("DAY 4: TRAINING & EVALUATING BASELINE INTRUSION DETECTION MODELS")
    print("=" * 84)

    X_train, X_test, y_train, y_test, class_names = load_processed_splits()
    benign_idx = class_names.index("BENIGN")

    if len(X_train) > MAX_TRAIN_SAMPLES:
        X_fit, _, y_fit, _ = train_test_split(
            X_train,
            y_train,
            train_size=MAX_TRAIN_SAMPLES,
            stratify=y_train,
            random_state=42,
        )
    else:
        X_fit, y_fit = X_train, y_train

    print(f"Full Train Split   : {X_train.shape[0]:,} flows x {X_train.shape[1]} features")
    print(f"Baseline Fit Subset: {X_fit.shape[0]:,} stratified flows (all 15 classes)")
    print(f"Full Test Split    : {X_test.shape[0]:,} unseen flows x {X_test.shape[1]} features\n")

    models = get_baseline_models()
    results = {}

    for model_name, (filename, model) in models.items():
        print("-" * 84)
        print(f"[Training] {model_name} on {len(X_fit):,} flows...")
        start_time = time.perf_counter()
        model.fit(X_fit, y_fit)
        train_seconds = time.perf_counter() - start_time

        print(f"\n[Evaluating] {model_name} on all {len(X_test):,} test flows...")
        y_pred = model.predict(X_test)

        # Multi-class metrics (actual test set values)
        acc = float(accuracy_score(y_test, y_pred))
        prec_w = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
        rec_w = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
        f1_w = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

        prec_m = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
        rec_m = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
        f1_m = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

        # Binary IDS detection metrics (0 = BENIGN, 1 = Any ATTACK)
        y_test_bin = (y_test != benign_idx).astype(int)
        y_pred_bin = (y_pred != benign_idx).astype(int)
        bin_prec = float(precision_score(y_test_bin, y_pred_bin, zero_division=0))
        bin_rec = float(recall_score(y_test_bin, y_pred_bin, zero_division=0))
        bin_f1 = float(f1_score(y_test_bin, y_pred_bin, zero_division=0))

        # Save trained model artifact
        model_path = ARTIFACTS_DIR / filename
        joblib.dump(model, model_path)
        size_mb = model_path.stat().st_size / (1024 ** 2)

        # Save confusion matrix plot
        slug = model_name.lower().replace(" ", "_")
        cm_path = PLOTS_DIR / f"cm_{slug}.png"
        save_confusion_matrix(y_test, y_pred, class_names, model_name, cm_path)

        per_class_report = classification_report(
            y_test, y_pred, target_names=class_names, zero_division=0
        )

        results[model_name] = {
            "train_samples": int(len(X_fit)),
            "test_samples": int(len(X_test)),
            "train_time_sec": round(train_seconds, 2),
            "model_artifact": str(model_path),
            "model_size_mb": round(size_mb, 2),
            "confusion_matrix_plot": str(cm_path),
            "accuracy": round(acc, 6),
            "weighted_precision": round(prec_w, 6),
            "weighted_recall": round(rec_w, 6),
            "weighted_f1": round(f1_w, 6),
            "macro_precision": round(prec_m, 6),
            "macro_recall": round(rec_m, 6),
            "macro_f1": round(f1_m, 6),
            "binary_attack_precision": round(bin_prec, 6),
            "binary_attack_recall": round(bin_rec, 6),
            "binary_attack_f1": round(bin_f1, 6),
            "classification_report": per_class_report,
        }

        print(
            f"  Done in {train_seconds:.1f}s | Accuracy: {acc:.4f} | "
            f"Weighted F1: {f1_w:.4f} | Macro F1: {f1_m:.4f} | Saved: {model_path.name} ({size_mb:.2f} MB)"
        )

    lr = results["Logistic Regression"]
    dt = results["Decision Tree"]
    rf = results["Random Forest"]

    table_lines = [
        "# Day 4: Baseline Machine Learning Model Comparison (Actual Test Results)",
        "",
        f"Trained on a **{len(X_fit):,}**-flow stratified subset and evaluated on all **{len(X_test):,}** unseen test flows across **15** traffic classes (`CIC-IDS2017`).",
        "",
        "## Multi-Class Comparison Table",
        "",
        "| Metric | Logistic Regression | Decision Tree | Random Forest |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Accuracy** | {lr['accuracy']:.4f} | {dt['accuracy']:.4f} | {rf['accuracy']:.4f} |",
        f"| **Precision (Weighted)** | {lr['weighted_precision']:.4f} | {dt['weighted_precision']:.4f} | {rf['weighted_precision']:.4f} |",
        f"| **Recall (Weighted)** | {lr['weighted_recall']:.4f} | {dt['weighted_recall']:.4f} | {rf['weighted_recall']:.4f} |",
        f"| **F1-Score (Weighted)** | {lr['weighted_f1']:.4f} | {dt['weighted_f1']:.4f} | {rf['weighted_f1']:.4f} |",
        f"| **Precision (Macro)** | {lr['macro_precision']:.4f} | {dt['macro_precision']:.4f} | {rf['macro_precision']:.4f} |",
        f"| **Recall (Macro)** | {lr['macro_recall']:.4f} | {dt['macro_recall']:.4f} | {rf['macro_recall']:.4f} |",
        f"| **F1-Score (Macro)** | {lr['macro_f1']:.4f} | {dt['macro_f1']:.4f} | {rf['macro_f1']:.4f} |",
        f"| **Binary Attack Recall** | {lr['binary_attack_recall']:.4f} | {dt['binary_attack_recall']:.4f} | {rf['binary_attack_recall']:.4f} |",
        f"| **Training Time (sec)** | {lr['train_time_sec']:.2f}s | {dt['train_time_sec']:.2f}s | {rf['train_time_sec']:.2f}s |",
    ]

    md_report_path = ARTIFACTS_DIR / "baseline_comparison.md"
    json_report_path = ARTIFACTS_DIR / "baseline_comparison.json"

    md_report_path.write_text("\n".join(table_lines) + "\n", encoding="utf-8")
    json_report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("\n" + "=" * 84)
    print("ACTUAL BASELINE MODEL COMPARISON TABLE")
    print("=" * 84)
    for line in table_lines[6:]:
        print(line)
    print("=" * 84)
    print(f"[Saved] Comparison Table : {md_report_path}")
    print(f"[Saved] Detailed Metrics : {json_report_path}")
    print(f"[Saved] Confusion Plots  : {PLOTS_DIR}")
    print("\nDAY 4 BASELINE TRAINING COMPLETE!")

    return results


if __name__ == "__main__":
    train_and_evaluate_baselines()