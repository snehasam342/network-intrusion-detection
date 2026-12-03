import json
import time
from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import SelectFromModel
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline


PROCESSED_DATA_PATH = Path("data") / "processed" / "cicids2017_processed.npz"
ARTIFACTS_DIR = Path("artifacts")
PLOTS_DIR = ARTIFACTS_DIR / "plots"
METADATA_PATH = ARTIFACTS_DIR / "feature_metadata.json"
BASELINE_METRICS_PATH = ARTIFACTS_DIR / "baseline_comparison.json"

TUNE_SUBSET_SIZE = 180_000
FINAL_TRAIN_SIZE = 300_000


def load_data_and_baseline() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[str], list[str], dict]:
    """Load Day 3 processed splits, feature names, and Day 4 Random Forest baseline."""
    if not PROCESSED_DATA_PATH.exists():
        raise FileNotFoundError(
            f"Missing '{PROCESSED_DATA_PATH}'. Run 'python -m src.preprocessing.preprocess' first."
        )
    if not BASELINE_METRICS_PATH.exists():
        raise FileNotFoundError(
            f"Missing '{BASELINE_METRICS_PATH}'. Run 'python -m src.models.train_baselines' first."
        )

    data = np.load(PROCESSED_DATA_PATH)
    X_train = data["X_train"]
    X_test = data["X_test"]
    y_train = data["y_train"]
    y_test = data["y_test"]

    metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    feature_names = metadata["selected_features"]
    class_mapping = metadata["class_mapping"]
    class_names = [class_mapping[str(i)] for i in range(len(class_mapping))]

    baseline_all = json.loads(BASELINE_METRICS_PATH.read_text(encoding="utf-8"))
    rf_baseline = baseline_all["Random Forest"]

    return X_train, X_test, y_train, y_test, feature_names, class_names, rf_baseline


def build_cv_safe_tuning_set(
    X_train: np.ndarray, y_train: np.ndarray, subset_size: int = TUNE_SUBSET_SIZE, min_per_class: int = 3
) -> tuple[np.ndarray, np.ndarray]:
    """Create a stratified tuning slice while ensuring ultra-rare classes have >=3 samples for 3-fold CV."""
    X_sub, _, y_sub, _ = train_test_split(
        X_train, y_train, train_size=subset_size, stratify=y_train, random_state=42
    )
    rng = np.random.default_rng(42)
    extra_X = []
    extra_y = []

    for cls_id in np.unique(y_train):
        current_count = int((y_sub == cls_id).sum())
        if current_count < min_per_class:
            needed = min_per_class - current_count
            pool_idx = np.where(y_train == cls_id)[0]
            chosen_idx = rng.choice(pool_idx, size=needed, replace=len(pool_idx) < needed)
            extra_X.append(X_train[chosen_idx])
            extra_y.append(y_train[chosen_idx])

    if extra_X:
        X_sub = np.vstack([X_sub] + extra_X)
        y_sub = np.concatenate([y_sub] + extra_y)

    return X_sub, y_sub


def save_confusion_matrix(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
    title: str,
    output_path: Path,
) -> None:
    """Plot and save a row-normalized 15-class confusion matrix heatmap."""
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names))))
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(
        cm.astype(np.float64),
        row_sums,
        out=np.zeros_like(cm, dtype=np.float64),
        where=row_sums != 0,
    ) * 100.0

    plt.figure(figsize=(14, 11))
    sns.heatmap(
        cm_norm,
        annot=True,
        fmt=".1f",
        cmap="Greens",
        xticklabels=class_names,
        yticklabels=class_names,
        cbar_kws={"label": "Row Recall (%)"},
    )
    plt.title(title, fontsize=13, fontweight="bold")
    plt.xlabel("Predicted Traffic Class")
    plt.ylabel("Actual Traffic Class")
    plt.xticks(rotation=45, ha="right", fontsize=8)
    plt.yticks(rotation=0, fontsize=8)
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def run_model_improvement() -> dict:
    """Run CV-backed feature selection, imbalance tuning, and final candidate evaluation."""
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 88)
    print("DAY 5: MODEL IMPROVEMENT (CROSS-VALIDATION, CLASS WEIGHTING, TUNING & FEATURE SELECTION)")
    print("=" * 88)

    X_train, X_test, y_train, y_test, feature_names, class_names, baseline_rf = load_data_and_baseline()
    benign_idx = class_names.index("BENIGN")

    X_tune, y_tune = build_cv_safe_tuning_set(X_train, y_train)
    cv = StratifiedKFold(n_splits=3, shuffle=True, random_state=42)

    print(f"Tuning Subset (3-Fold CV) : {X_tune.shape[0]:,} stratified flows x {X_tune.shape[1]} features")
    print(f"Final Fit Split           : {FINAL_TRAIN_SIZE:,} stratified flows (same as Day 4 baseline)")
    print(f"Unseen Evaluation Split   : {X_test.shape[0]:,} test flows\n")

    # -------------------------------------------------------------------------
    # STEP 1: Test whether Feature Selection improves 3-Fold CV Macro F1
    # -------------------------------------------------------------------------
    print("-" * 88)
    print("[Experiment 1] Evaluating Feature Selection via 3-Fold Stratified CV (Macro F1)...")
    probe_rf = RandomForestClassifier(
        n_estimators=40, max_depth=20, class_weight="balanced_subsample", n_jobs=-1, random_state=42
    )
    all_feat_scores = cross_val_score(probe_rf, X_tune, y_tune, cv=cv, scoring="f1_macro", n_jobs=1)
    all_feat_cv = float(all_feat_scores.mean())

    selector_pipe = Pipeline(
        steps=[
            (
                "selector",
                SelectFromModel(
                    RandomForestClassifier(
                        n_estimators=40, max_depth=20, class_weight="balanced_subsample", n_jobs=-1, random_state=42
                    ),
                    threshold="0.5*mean",
                ),
            ),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=40, max_depth=20, class_weight="balanced_subsample", n_jobs=-1, random_state=42
                ),
            ),
        ]
    )
    sel_feat_scores = cross_val_score(selector_pipe, X_tune, y_tune, cv=cv, scoring="f1_macro", n_jobs=1)
    sel_feat_cv = float(sel_feat_scores.mean())

    use_feature_selection = sel_feat_cv > all_feat_cv
    print(f"  All 69 Features   -> 3-Fold CV Macro F1: {all_feat_cv:.4f} (+/- {all_feat_scores.std():.4f})")
    print(f"  Pruned Features   -> 3-Fold CV Macro F1: {sel_feat_cv:.4f} (+/- {sel_feat_scores.std():.4f})")
    print(
        f"  Decision          -> {'Keep Feature Selection' if use_feature_selection else 'Keep All 69 Features (higher CV Macro F1)'}"
    )

    # -------------------------------------------------------------------------
    # STEP 2: Hyperparameter & Class-Weighting Search with Stratified K-Fold CV
    # -------------------------------------------------------------------------
    print("\n" + "-" * 88)
    print("[Experiment 2] RandomizedSearchCV (6 candidates x 3 folds = 18 fits) optimizing Macro F1...")

    if use_feature_selection:
        base_estimator = Pipeline(
            steps=[
                (
                    "selector",
                    SelectFromModel(
                        RandomForestClassifier(
                            n_estimators=40, max_depth=20, class_weight="balanced_subsample", n_jobs=-1, random_state=42
                        ),
                        threshold="0.5*mean",
                    ),
                ),
                ("clf", RandomForestClassifier(n_estimators=50, n_jobs=-1, random_state=42)),
            ]
        )
        param_distributions = {
            "clf__class_weight": ["balanced_subsample", "balanced", None],
            "clf__max_depth": [20, 28, None],
            "clf__min_samples_leaf": [1, 2, 4],
            "clf__max_features": ["sqrt", 0.3],
        }
    else:
        base_estimator = RandomForestClassifier(n_estimators=50, n_jobs=-1, random_state=42)
        param_distributions = {
            "class_weight": ["balanced_subsample", "balanced", None],
            "max_depth": [20, 28, None],
            "min_samples_leaf": [1, 2, 4],
            "max_features": ["sqrt", 0.3],
        }

    search = RandomizedSearchCV(
        estimator=base_estimator,
        param_distributions=param_distributions,
        n_iter=6,
        scoring="f1_macro",
        cv=cv,
        n_jobs=1,
        verbose=1,
        random_state=42,
    )
    search.fit(X_tune, y_tune)

    best_params = search.best_params_
    best_cv_macro_f1 = float(search.best_score_)
    print(f"\n  Best 3-Fold CV Macro F1 : {best_cv_macro_f1:.4f}")
    print(f"  Best Hyperparameters    : {best_params}")

    # -------------------------------------------------------------------------
    # STEP 3: Train Final Candidate Model (100 trees) on Full 300k Split & Test
    # -------------------------------------------------------------------------
    print("\n" + "-" * 88)
    print(f"[Final Candidate] Fitting tuned Random Forest (100 trees) on {FINAL_TRAIN_SIZE:,} flows...")

    final_model = clone(search.best_estimator_)
    if use_feature_selection:
        final_model.named_steps["clf"].set_params(n_estimators=100, verbose=1)
    else:
        final_model.set_params(n_estimators=100, verbose=1)

    X_fit, _, y_fit, _ = train_test_split(
        X_train, y_train, train_size=FINAL_TRAIN_SIZE, stratify=y_train, random_state=42
    )

    start_time = time.perf_counter()
    final_model.fit(X_fit, y_fit)
    train_seconds = time.perf_counter() - start_time

    print(f"\n[Evaluating] Final Candidate Model on all {len(X_test):,} unseen test flows...")
    y_pred = final_model.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    prec_w = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
    rec_w = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
    f1_w = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

    prec_m = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
    rec_m = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
    f1_m = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

    y_test_bin = (y_test != benign_idx).astype(int)
    y_pred_bin = (y_pred != benign_idx).astype(int)
    bin_prec = float(precision_score(y_test_bin, y_pred_bin, zero_division=0))
    bin_rec = float(recall_score(y_test_bin, y_pred_bin, zero_division=0))
    bin_f1 = float(f1_score(y_test_bin, y_pred_bin, zero_division=0))

    # Save final candidate model & confusion matrix
    candidate_path = ARTIFACTS_DIR / "final_candidate_model.joblib"
    joblib.dump(final_model, candidate_path)
    size_mb = candidate_path.stat().st_size / (1024 ** 2)

    cm_path = PLOTS_DIR / "cm_random_forest_improved.png"
    save_confusion_matrix(
        y_test,
        y_pred,
        class_names,
        "Normalized Confusion Matrix (%) — Improved Random Forest (Final Candidate)",
        cm_path,
    )

    # Extract top 10 most important features
    rf_estimator = final_model.named_steps["clf"] if use_feature_selection else final_model
    active_features = (
        [f for f, keep in zip(feature_names, final_model.named_steps["selector"].get_support()) if keep]
        if use_feature_selection
        else feature_names
    )
    importances = rf_estimator.feature_importances_
    top_idx = np.argsort(importances)[::-1][:10]
    top_features = [
        {"feature": active_features[i], "importance": round(float(importances[i]), 6)}
        for i in top_idx
    ]

    tuned_metrics = {
        "train_samples": int(len(X_fit)),
        "test_samples": int(len(X_test)),
        "feature_selection_applied": bool(use_feature_selection),
        "active_feature_count": int(len(active_features)),
        "cv_macro_f1_all_features": round(all_feat_cv, 6),
        "cv_macro_f1_selected_features": round(sel_feat_cv, 6),
        "best_cv_macro_f1": round(best_cv_macro_f1, 6),
        "best_params": best_params,
        "train_time_sec": round(train_seconds, 2),
        "model_artifact": str(candidate_path),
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
        "top_10_features": top_features,
        "classification_report": classification_report(
            y_test, y_pred, target_names=class_names, zero_division=0
        ),
    }

    def fmt_delta(after: float, before: float) -> str:
        diff = after - before
        sign = "+" if diff >= 0 else ""
        return f"{sign}{diff:.4f}"

    table_lines = [
        "# Day 5: Model Improvement Comparison (Before vs. After Tuning)",
        "",
        "Evaluated on all **504,473** unseen test flows across **15** traffic classes (`CIC-IDS2017`).",
        "",
        "## Experimentally Justified Decisions",
        f"- **Cross-Validation Setup:** 3-Fold `StratifiedKFold` optimizing **Macro F1** across all 15 classes.",
        f"- **Feature Selection Check:** All 69 features achieved `{all_feat_cv:.4f}` CV Macro F1 vs. `{sel_feat_cv:.4f}` after variance-importance pruning -> **{'Applied pruning' if use_feature_selection else 'Retained all 69 features'}**.",
        f"- **Selected Hyperparameters:** `{best_params}` with `n_estimators=100` (Best 3-Fold CV Macro F1 = `{best_cv_macro_f1:.4f}`).",
        "",
        "## Before Improvement vs. After Improvement (Actual Test Metrics)",
        "",
        "| Metric | Baseline Random Forest (Day 4) | Improved Random Forest (Day 5) | Change (Delta) |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Accuracy** | {baseline_rf['accuracy']:.4f} | {tuned_metrics['accuracy']:.4f} | {fmt_delta(tuned_metrics['accuracy'], baseline_rf['accuracy'])} |",
        f"| **Precision (Weighted)** | {baseline_rf['weighted_precision']:.4f} | {tuned_metrics['weighted_precision']:.4f} | {fmt_delta(tuned_metrics['weighted_precision'], baseline_rf['weighted_precision'])} |",
        f"| **Recall (Weighted)** | {baseline_rf['weighted_recall']:.4f} | {tuned_metrics['weighted_recall']:.4f} | {fmt_delta(tuned_metrics['weighted_recall'], baseline_rf['weighted_recall'])} |",
        f"| **F1-Score (Weighted)** | {baseline_rf['weighted_f1']:.4f} | {tuned_metrics['weighted_f1']:.4f} | {fmt_delta(tuned_metrics['weighted_f1'], baseline_rf['weighted_f1'])} |",
        f"| **Precision (Macro)** | {baseline_rf['macro_precision']:.4f} | {tuned_metrics['macro_precision']:.4f} | {fmt_delta(tuned_metrics['macro_precision'], baseline_rf['macro_precision'])} |",
        f"| **Recall (Macro)** | {baseline_rf['macro_recall']:.4f} | {tuned_metrics['macro_recall']:.4f} | {fmt_delta(tuned_metrics['macro_recall'], baseline_rf['macro_recall'])} |",
        f"| **F1-Score (Macro)** | {baseline_rf['macro_f1']:.4f} | {tuned_metrics['macro_f1']:.4f} | {fmt_delta(tuned_metrics['macro_f1'], baseline_rf['macro_f1'])} |",
        f"| **Binary Attack Precision** | {baseline_rf['binary_attack_precision']:.4f} | {tuned_metrics['binary_attack_precision']:.4f} | {fmt_delta(tuned_metrics['binary_attack_precision'], baseline_rf['binary_attack_precision'])} |",
        f"| **Binary Attack Recall** | {baseline_rf['binary_attack_recall']:.4f} | {tuned_metrics['binary_attack_recall']:.4f} | {fmt_delta(tuned_metrics['binary_attack_recall'], baseline_rf['binary_attack_recall'])} |",
        f"| **Binary Attack F1** | {baseline_rf['binary_attack_f1']:.4f} | {tuned_metrics['binary_attack_f1']:.4f} | {fmt_delta(tuned_metrics['binary_attack_f1'], baseline_rf['binary_attack_f1'])} |",
        f"| **Training Time (sec)** | {baseline_rf['train_time_sec']:.2f}s | {tuned_metrics['train_time_sec']:.2f}s | {fmt_delta(tuned_metrics['train_time_sec'], baseline_rf['train_time_sec'])}s |",
        "",
        "## Top 10 Most Important Network Flow Features",
        "",
        "| Rank | Feature Name | Gini Importance |",
        "| :---: | :--- | :---: |",
    ]
    for rank, item in enumerate(top_features, start=1):
        table_lines.append(f"| {rank} | `{item['feature']}` | {item['importance']:.4f} |")

    md_path = ARTIFACTS_DIR / "model_improvement_comparison.md"
    json_path = ARTIFACTS_DIR / "model_improvement_comparison.json"

    md_path.write_text("\n".join(table_lines) + "\n", encoding="utf-8")
    json_path.write_text(
        json.dumps({"baseline_random_forest": baseline_rf, "improved_random_forest": tuned_metrics}, indent=2),
        encoding="utf-8",
    )

    print("\n" + "=" * 88)
    print("BEFORE vs. AFTER IMPROVEMENT COMPARISON TABLE (ACTUAL TEST RESULTS)")
    print("=" * 88)
    for line in table_lines[10:24]:
        print(line)
    print("=" * 88)
    print(f"[Saved] Final Candidate Model : {candidate_path} ({size_mb:.2f} MB)")
    print(f"[Saved] Comparison Report     : {md_path}")
    print(f"[Saved] Detailed JSON Metrics : {json_path}")
    print(f"[Saved] Confusion Matrix Plot : {cm_path}")
    print("\nDAY 5 MODEL IMPROVEMENT COMPLETE!")

    return tuned_metrics


if __name__ == "__main__":
    run_model_improvement()