# Day 5: Model Improvement Comparison (Before vs. After Tuning)

Evaluated on all **504,473** unseen test flows across **15** traffic classes (`CIC-IDS2017`).

## Experimentally Justified Decisions
- **Cross-Validation Setup:** 3-Fold `StratifiedKFold` optimizing **Macro F1** across all 15 classes.
- **Feature Selection Check:** All 69 features achieved `0.7724` CV Macro F1 vs. `0.7791` after variance-importance pruning -> **Applied pruning**.
- **Selected Hyperparameters:** `{'clf__min_samples_leaf': 1, 'clf__max_features': 'sqrt', 'clf__max_depth': None, 'clf__class_weight': None}` with `n_estimators=100` (Best 3-Fold CV Macro F1 = `0.7848`).

## Before Improvement vs. After Improvement (Actual Test Metrics)

| Metric | Baseline Random Forest (Day 4) | Improved Random Forest (Day 5) | Change (Delta) |
| :--- | :---: | :---: | :---: |
| **Accuracy** | 0.9981 | 0.9982 | +0.0001 |
| **Precision (Weighted)** | 0.9979 | 0.9981 | +0.0001 |
| **Recall (Weighted)** | 0.9981 | 0.9982 | +0.0001 |
| **F1-Score (Weighted)** | 0.9979 | 0.9981 | +0.0002 |
| **Precision (Macro)** | 0.7894 | 0.7899 | +0.0006 |
| **Recall (Macro)** | 0.7555 | 0.7343 | -0.0212 |
| **F1-Score (Macro)** | 0.7643 | 0.7543 | -0.0100 |
| **Binary Attack Precision** | 0.9969 | 0.9964 | -0.0005 |
| **Binary Attack Recall** | 0.9937 | 0.9950 | +0.0013 |
| **Binary Attack F1** | 0.9953 | 0.9957 | +0.0004 |
| **Training Time (sec)** | 13.74s | 59.90s | +46.1600s |

## Top 10 Most Important Network Flow Features

| Rank | Feature Name | Gini Importance |
| :---: | :--- | :---: |
| 1 | `Bwd Packet Length Std` | 0.0732 |
| 2 | `Bwd Packet Length Mean` | 0.0548 |
| 3 | `Packet Length Std` | 0.0537 |
| 4 | `Packet Length Variance` | 0.0531 |
| 5 | `Average Packet Size` | 0.0493 |
| 6 | `Avg Bwd Segment Size` | 0.0429 |
| 7 | `Subflow Fwd Bytes` | 0.0425 |
| 8 | `Packet Length Mean` | 0.0419 |
| 9 | `Total Length of Fwd Packets` | 0.0397 |
| 10 | `Bwd Packet Length Max` | 0.0393 |
