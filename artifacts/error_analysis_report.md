# Day 6: Error Analysis & Explainability Report

Evaluated `artifacts/final_candidate_model.joblib` on all **504,473** unseen test flows (`419,297` BENIGN, `85,176` attack flows across 14 attack classes).

## Problem:
- Although the tuned Random Forest achieves high overall accuracy (`99.78%`) and binary attack recall (`99.50%`), multi-class Macro F1 (`0.7543`) shows uneven error behavior across specific attack families and rare classes.
- Across `504,473` unseen test flows, the model produced **304 false positives** (benign flows flagged as attacks) and **423 false negatives** (malicious flows missed as `BENIGN`), alongside within-family attack misclassifications.

## False positives:
- **Measured Rate:** **304** out of **419,297** `BENIGN` test flows (**0.073%** false alarm rate; True Negative Rate = **99.927%**).
- **Confidence Pattern:** Mean model confidence on false positives is **0.8363** compared to **0.9987** on correctly cleared `BENIGN` flows, confirming that false alarms cluster in lower-confidence boundary regions.
- **Attack Labels Most Frequently Assigned to Normal Traffic:** `PortScan` (181 flows, 59.54%), `Bot` (51 flows, 16.78%), `DoS Hulk` (49 flows, 16.12%), `DoS GoldenEye` (13 flows, 4.28%).

| Flagged As (Predicted Attack) | False Positive Count | Share of All False Positives |
| :--- | :---: | :---: |
| `PortScan` | 181 | 59.54% |
| `Bot` | 51 | 16.78% |
| `DoS Hulk` | 49 | 16.12% |
| `DoS GoldenEye` | 13 | 4.28% |
| `DoS Slowhttptest` | 10 | 3.29% |

## False negatives:
- **Measured Rate:** **423** out of **85,176** malicious test flows (**0.497%** missed-attack rate; Binary Attack Recall = **99.503%**).
- **Confidence Pattern:** Mean predicted confidence when an attack was misclassified as `BENIGN` is **0.6994**.
- **Malicious Classes Most Frequently Missed as BENIGN:** `Bot` (157 of 391 missed, 40.15%), `DoS Hulk` (109 of 34,570 missed, 0.32%), `DDoS` (32 of 25,603 missed, 0.12%), `DoS GoldenEye` (31 of 2,057 missed, 1.51%).

| Attack Class | Total Test Flows | Missed as BENIGN (FN) | Class False Negative Rate |
| :--- | :---: | :---: | :---: |
| `Bot` | 391 | 157 | 40.15% |
| `DoS Hulk` | 34,570 | 109 | 0.32% |
| `DDoS` | 25,603 | 32 | 0.12% |
| `DoS GoldenEye` | 2,057 | 31 | 1.51% |
| `SSH-Patator` | 644 | 18 | 2.80% |
| `Web Attack - Brute Force` | 294 | 15 | 5.10% |
| `DoS Slowhttptest` | 1,046 | 12 | 1.15% |
| `DoS slowloris` | 1,077 | 10 | 0.93% |
| `FTP-Patator` | 1,187 | 10 | 0.84% |
| `PortScan` | 18,164 | 10 | 0.06% |
| `Web Attack - XSS` | 130 | 8 | 6.15% |
| `Infiltration` | 7 | 7 | 100.00% |
| `Web Attack - Sql Injection` | 4 | 3 | 75.00% |
| `Heartbleed` | 2 | 1 | 50.00% |

## Difficult classes:
- **Lowest F1-Score Classes on Unseen Test Data:** `Infiltration` (F1=0.0000, Recall=0.0000, Support=7), `Web Attack - Sql Injection` (F1=0.0000, Recall=0.0000, Support=4), `Web Attack - XSS` (F1=0.2897, Recall=0.2385, Support=130), `Heartbleed` (F1=0.6667, Recall=0.5000, Support=2), `Bot` (F1=0.6923, Recall=0.5985, Support=391), `Web Attack - Brute Force` (F1=0.7326, Recall=0.7687, Support=294).
- **Two Distinct Failure Modes Observed in the Confusion Matrix:**
  1. **Severe Training Scarcity (Ultra-Rare Classes):** Classes with very few test/training instances (`Heartbleed`, `Web Attack - Sql Injection`, `Infiltration`) suffer sharp recall drops because individual leaf splits have minimal support.
  2. **Intra-Family Behavioral Overlap:** `Web Attack - XSS` and `Web Attack - Brute Force` confuse primarily with each other rather than `BENIGN`, while `DoS GoldenEye` / `DoS slowloris` occasionally overlap with `DoS Hulk` or `BENIGN`.

| Traffic Class | Support | Precision | Recall | F1-Score | Misclassified | Top Wrong Prediction (Count) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `BENIGN` | 419,297 | 0.9990 | 0.9993 | 0.9991 | 304 | `PortScan` (181) |
| `Bot` | 391 | 0.8211 | 0.5985 | 0.6923 | 157 | `BENIGN` (157) |
| `DDoS` | 25,603 | 0.9997 | 0.9986 | 0.9991 | 36 | `BENIGN` (32) |
| `DoS GoldenEye` | 2,057 | 0.9873 | 0.9791 | 0.9832 | 43 | `BENIGN` (31) |
| `DoS Hulk` | 34,570 | 0.9979 | 0.9961 | 0.9970 | 134 | `BENIGN` (109) |
| `DoS Slowhttptest` | 1,046 | 0.9866 | 0.9876 | 0.9871 | 13 | `BENIGN` (12) |
| `DoS slowloris` | 1,077 | 0.9991 | 0.9879 | 0.9935 | 13 | `BENIGN` (10) |
| `FTP-Patator` | 1,187 | 1.0000 | 0.9907 | 0.9953 | 11 | `BENIGN` (10) |
| `Heartbleed` | 2 | 1.0000 | 0.5000 | 0.6667 | 1 | `BENIGN` (1) |
| `Infiltration` | 7 | 0.0000 | 0.0000 | 0.0000 | 7 | `BENIGN` (7) |
| `PortScan` | 18,164 | 0.9899 | 0.9988 | 0.9943 | 22 | `BENIGN` (10) |
| `SSH-Patator` | 644 | 1.0000 | 0.9705 | 0.9850 | 19 | `BENIGN` (18) |
| `Web Attack - Brute Force` | 294 | 0.6997 | 0.7687 | 0.7326 | 68 | `Web Attack - XSS` (53) |
| `Web Attack - Sql Injection` | 4 | 0.0000 | 0.0000 | 0.0000 | 4 | `BENIGN` (3) |
| `Web Attack - XSS` | 130 | 0.3690 | 0.2385 | 0.2897 | 99 | `Web Attack - Brute Force` (91) |

## Important features:
- **Top 5 Global Predictors (Random Forest Gini Importance):** `Bwd Packet Length Std` (0.0732), `Bwd Packet Length Mean` (0.0548), `Packet Length Std` (0.0537), `Packet Length Variance` (0.0531), `Average Packet Size` (0.0493).
- **SHAP Explainability Status:** Skipped cleanly (ModuleNotFoundError); used exact Random Forest Gini importance.

| Rank | Feature Name | Gini Importance | True BENIGN Mean (z) | False Positive Mean (z) | Missed Attack FN Mean (z) |
| :---: | :--- | :---: | :---: | :---: | :---: |
| 1 | `Bwd Packet Length Std` | 0.073205 | -0.276 | -0.408 | -0.335 |
| 2 | `Bwd Packet Length Mean` | 0.054842 | -0.268 | -0.509 | -0.426 |
| 3 | `Packet Length Std` | 0.053741 | -0.258 | -0.477 | -0.392 |
| 4 | `Packet Length Variance` | 0.053119 | -0.241 | -0.304 | -0.277 |
| 5 | `Average Packet Size` | 0.049349 | -0.235 | -0.584 | -0.485 |
| 6 | `Avg Bwd Segment Size` | 0.042886 | — | — | — |
| 7 | `Subflow Fwd Bytes` | 0.042530 | — | — | — |
| 8 | `Packet Length Mean` | 0.041891 | — | — | — |
| 9 | `Total Length of Fwd Packets` | 0.039720 | — | — | — |
| 10 | `Bwd Packet Length Max` | 0.039325 | — | — | — |

## Possible reason:
- **Feature-Space Overlap on Top Predictors:** As shown in the standardized feature comparison above, missed attacks (`False Negatives`) exhibit mean z-scores on the top packet-length and subflow features that sit much closer to normal `BENIGN` traffic than high-volume floods do, making low-rate or stealthy flows harder to separate with axis-aligned splits.
- **Shared HTTP/Port Signatures Across Web Attacks:** `Web Attack - Brute Force`, `Web Attack - XSS`, and `Web Attack - Sql Injection` all operate over standard HTTP/HTTPS ports (`80`/`443`) using short TCP sessions; because flow-level CIC-IDS2017 statistics do not inspect raw HTTP payload strings, these three sub-classes overlap heavily.
- **Extreme Class Imbalance:** `BENIGN` accounts for over 83% of all flows while the smallest attack classes represent less than 0.01%, leaving very few examples for deep tree leaves to generalize cleanly.

## Potential improvement:
- **Probability Threshold & Alert Routing Calibration:** Because false positives (`avg confidence = 0.8363`) and false negatives (`avg confidence = 0.6994`) show lower confidence than clear `BENIGN` traffic (`0.9987`), routing predictions with confidence below `0.75` to a 'Low-Confidence / Analyst Review' queue can cut alert fatigue without hiding real threats.
- **Hierarchical Two-Stage Classification:** Separate detection into Stage 1 (`BENIGN` vs. `ATTACK`) and Stage 2 (specialized multi-class attack classifier, grouping `Web Attacks` together when payload inspection is unavailable).
- **Targeted Minority Augmentation / Cost-Sensitive Gradient Boosting:** Evaluate SMOTE/ADASYN oversampling or class-weighted `HistGradientBoostingClassifier` / `XGBoost` specifically on classes with fewer than 500 training samples (`Heartbleed`, `Infiltration`, `Sql Injection`, `XSS`).
