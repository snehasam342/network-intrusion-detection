# Day 4: Baseline Machine Learning Model Comparison (Actual Test Results)

Trained on a **300,000**-flow stratified subset and evaluated on all **504,473** unseen test flows across **15** traffic classes (`CIC-IDS2017`).

## Multi-Class Comparison Table

| Metric | Logistic Regression | Decision Tree | Random Forest |
| :--- | :---: | :---: | :---: |
| **Accuracy** | 0.9703 | 0.9972 | 0.9981 |
| **Precision (Weighted)** | 0.9722 | 0.9971 | 0.9979 |
| **Recall (Weighted)** | 0.9703 | 0.9972 | 0.9981 |
| **F1-Score (Weighted)** | 0.9700 | 0.9972 | 0.9979 |
| **Precision (Macro)** | 0.5159 | 0.7748 | 0.7894 |
| **Recall (Macro)** | 0.4619 | 0.7539 | 0.7555 |
| **F1-Score (Macro)** | 0.4644 | 0.7634 | 0.7643 |
| **Binary Attack Recall** | 0.9350 | 0.9914 | 0.9937 |
| **Training Time (sec)** | 9.25s | 29.09s | 13.74s |
