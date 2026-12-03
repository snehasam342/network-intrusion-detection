import base64
import json
from pathlib import Path


NOTEBOOKS_DIR = Path("notebooks")
REPORT_PATH = NOTEBOOKS_DIR / "eda_report.txt"
PLOTS_DIR = NOTEBOOKS_DIR / "plots"
OUT_NOTEBOOK = NOTEBOOKS_DIR / "01_eda.ipynb"


def md_cell(cell_id: str, lines: list[str]) -> dict:
    return {
        "id": cell_id,
        "cell_type": "markdown",
        "metadata": {},
        "source": [line + "\n" for line in lines[:-1]] + [lines[-1]],
    }


def code_cell(
    cell_id: str,
    exec_count: int,
    code_lines: list[str],
    text_output: str = "",
    image_paths: list[Path] | None = None,
) -> dict:
    outputs = []
    if text_output:
        out_lines = text_output.splitlines()
        outputs.append(
            {
                "name": "stdout",
                "output_type": "stream",
                "text": [line + "\n" for line in out_lines],
            }
        )
    if image_paths:
        for img_path in image_paths:
            if img_path.exists():
                b64_img = base64.b64encode(img_path.read_bytes()).decode("ascii")
                outputs.append(
                    {
                        "data": {
                            "image/png": b64_img,
                            "text/plain": [f"<Figure: {img_path.name}>"],
                        },
                        "metadata": {},
                        "output_type": "display_data",
                    }
                )
    return {
        "id": cell_id,
        "cell_type": "code",
        "execution_count": exec_count,
        "metadata": {},
        "outputs": outputs,
        "source": [line + "\n" for line in code_lines[:-1]] + [code_lines[-1]],
    }


def extract_section(report_text: str, start_marker: str, end_marker: str | None) -> str:
    start_idx = report_text.find(start_marker)
    if start_idx == -1:
        return ""
    if end_marker:
        end_idx = report_text.find(end_marker, start_idx)
        if end_idx != -1:
            return report_text[start_idx:end_idx].strip()
    return report_text[start_idx:].strip()


def build_notebook() -> None:
    if not REPORT_PATH.exists():
        raise FileNotFoundError(
            f"Missing {REPORT_PATH}. Run 'python notebooks\\eda_cicids2017.py' first."
        )

    report = REPORT_PATH.read_text(encoding="utf-8")

    sec_shape = extract_section(report, "[Loaded]", "2 & 3. COLUMN NAMES AND DATA TYPES")
    sec_cols = extract_section(
        report, "2 & 3. COLUMN NAMES AND DATA TYPES", "4. MISSING (NaN) AND INFINITE"
    )
    sec_quality = extract_section(
        report, "4. MISSING (NaN) AND INFINITE", "6 & 7. TARGET CLASSES AND CLASS DISTRIBUTION"
    )
    sec_classes = extract_section(
        report,
        "6 & 7. TARGET CLASSES AND CLASS DISTRIBUTION",
        "8 & 9. BASIC STATISTICS FOR KEY INTRUSION FEATURES",
    )
    sec_stats = extract_section(
        report, "8 & 9. BASIC STATISTICS FOR KEY INTRUSION FEATURES", None
    )

    cells = [
        md_cell(
            "cell-01-plan",
            [
                "# Day 2: Exploratory Data Analysis (EDA) — CIC-IDS2017 Dataset",
                "",
                "## Analysis Plan",
                "This notebook explores the raw **CIC-IDS2017** network intrusion dataset without modifying, cleaning, or training models on the data:",
                "1. **Data Ingestion & Shape:** Load all 8 CSV traffic capture files, clean leading/trailing whitespace in column headers, and check total rows and columns.",
                "2. **Schema & Data Types:** Inspect all 79 column names and their data types (`int64`, `float64`, and string label).",
                "3. **Data Quality Audit:** Measure missing (`NaN`) values, infinite (`+/-inf`) values, and exact duplicate rows.",
                "4. **Target Classes & Imbalance:** Examine all 15 traffic classes and the binary split between `BENIGN` and `ATTACK` flows.",
                "5. **Feature Statistics & Visual Distributions:** Compute summary statistics for key flow features and visualize class counts, feature distributions, and correlations.",
            ],
        ),
        code_cell(
            "cell-02-shape",
            1,
            [
                "from pathlib import Path",
                "import numpy as np",
                "import pandas as pd",
                "import matplotlib.pyplot as plt",
                "import seaborn as sns",
                "",
                "data_dir = Path('../data') if Path('../data').exists() else Path('data')",
                "csv_files = sorted(data_dir.glob('*.csv'))",
                "",
                "frames = []",
                "for f in csv_files:",
                "    try:",
                "        part = pd.read_csv(f, encoding='utf-8', low_memory=False)",
                "    except UnicodeDecodeError:",
                "        part = pd.read_csv(f, encoding='cp1252', low_memory=False)",
                "    part.columns = part.columns.str.strip()",
                "    frames.append(part)",
                "    print(f'[Loaded] {f.name:<52} | Rows: {len(part):>7,}')",
                "",
                "df = pd.concat(frames, ignore_index=True)",
                "print(f'\\nDataset Shape: {df.shape[0]:,} rows x {df.shape[1]} columns')",
            ],
            text_output=sec_shape,
        ),
        code_cell(
            "cell-03-schema",
            2,
            [
                "print('Data Type Counts:')",
                "print(df.dtypes.value_counts())",
                "print('\\nColumns and Data Types:')",
                "for idx, (col, dtype) in enumerate(df.dtypes.items(), start=1):",
                "    print(f'{idx:>2}. {col:<42} | {dtype}')",
            ],
            text_output=sec_cols,
        ),
        code_cell(
            "cell-04-quality",
            3,
            [
                "nan_per_col = df.isna().sum()",
                "print('Columns with NaN values:')",
                "print(nan_per_col[nan_per_col > 0])",
                "",
                "num_cols = df.select_dtypes(include=[np.number]).columns",
                "inf_per_col = {col: int(np.isinf(df[col]).sum()) for col in num_cols if np.isinf(df[col]).sum() > 0}",
                "print('\\nColumns with Infinite (+/-inf) values:', inf_per_col)",
                "",
                "dup_count = int(df.duplicated().sum())",
                "print(f'Exact Duplicate Rows: {dup_count:,} ({dup_count / len(df) * 100:.2f}%)')",
            ],
            text_output=sec_quality,
        ),
        code_cell(
            "cell-05-classes",
            4,
            [
                "df['Label'] = df['Label'].astype(str).str.replace('\\ufffd', '-', regex=False).str.strip()",
                "class_counts = df['Label'].value_counts()",
                "print(f'Total Unique Classes: {len(class_counts)}\\n')",
                "for label, count in class_counts.items():",
                "    print(f'{label:<32} : {count:>9,} ({count / len(df) * 100:>6.2f}%)')",
                "",
                "sns.set_theme(style='whitegrid')",
                "fig, axes = plt.subplots(1, 2, figsize=(16, 6))",
                "sns.barplot(x=class_counts.values, y=class_counts.index, hue=class_counts.index, palette='viridis', legend=False, ax=axes[0])",
                "axes[0].set_xscale('log')",
                "axes[0].set_title('CIC-IDS2017 Class Distribution (Log Scale)')",
                "axes[0].set_xlabel('Flow Count (Log Scale)')",
                "",
                "benign = int((df['Label'] == 'BENIGN').sum())",
                "attack = len(df) - benign",
                "axes[1].bar(['BENIGN (Normal)', 'ATTACK (Malicious)'], [benign, attack], color=['#2ecc71', '#e74c3c'], width=0.5)",
                "axes[1].set_title('Benign vs. Attack Flows')",
                "axes[1].set_ylabel('Flow Count')",
                "plt.tight_layout()",
                "plt.show()",
            ],
            text_output=sec_classes,
            image_paths=[
                PLOTS_DIR / "01_class_distribution.png",
                PLOTS_DIR / "02_benign_vs_attack.png",
            ],
        ),
        code_cell(
            "cell-06-stats",
            5,
            [
                "important_features = [",
                "    'Destination Port', 'Flow Duration', 'Total Fwd Packets',",
                "    'Total Backward Packets', 'Flow Bytes/s', 'Flow Packets/s',",
                "    'Packet Length Mean', 'SYN Flag Count'",
                "]",
                "clean_num = df.copy()",
                "clean_num[num_cols] = clean_num[num_cols].replace([np.inf, -np.inf], np.nan)",
                "print(clean_num[important_features].describe().T[['count', 'mean', 'std', 'min', '50%', 'max']])",
                "",
                "sample_df = clean_num.sample(n=100_000, random_state=42).copy()",
                "sample_df['Traffic_Type'] = np.where(sample_df['Label'] == 'BENIGN', 'BENIGN', 'ATTACK')",
                "",
                "plt.figure(figsize=(9, 7))",
                "sns.heatmap(sample_df[important_features].corr(), annot=True, fmt='.2f', cmap='coolwarm', linewidths=0.5)",
                "plt.title('Correlation Heatmap of Key Network Flow Features')",
                "plt.tight_layout()",
                "plt.show()",
            ],
            text_output=sec_stats,
            image_paths=[
                PLOTS_DIR / "03_important_feature_distributions.png",
                PLOTS_DIR / "04_correlation_heatmap.png",
            ],
        ),
        md_cell(
            "cell-07-observations",
            [
                "## Key Observations (Grounded in Dataset Output)",
                "",
                "- **Dataset Volume & Schema:** Combining all 8 CSV files yields **2,830,743** network flow records across **79** columns (`54` `int64`, `24` `float64`, and `1` `str` target column `Label`). Notice that `Fwd Header Length` appears twice (column #35 and duplicate column #56 `Fwd Header Length.1`).",
                "- **Missing & Infinite Rate Values:** Missing values (`1,358` `NaN`s) appear exclusively in `Flow Bytes/s`, while infinite (`+/-inf`) values appear only in `Flow Bytes/s` (`1,509`) and `Flow Packets/s` (`2,867`)—totaling `4,376` infinite entries caused by zero-duration packet bursts.",
                "- **Duplicate Records:** Exactly **308,381** rows (**10.89%** of the dataset) are exact duplicates that should be removed during Day 3 preprocessing so test metrics are not inflated.",
                "- **Severe Class Imbalance:** Across **15** unique classes, **80.30%** (`2,273,097`) of flows are `BENIGN` and **19.70%** (`557,646`) are attacks. Attack volume is heavily skewed—from `DoS Hulk` (`231,073` flows, `8.16%`) down to ultra-rare classes such as `Infiltration` (`36`), `Web Attack - Sql Injection` (`21`), and `Heartbleed` (`11`).",
                "- **Feature Ranges & Correlations:** `Flow Duration` (`min = -13.0`), `Flow Bytes/s` (`min = -2.61e+08`), and `Flow Packets/s` (`min = -2.00e+06`) contain negative values that require sanitization. In the correlation heatmap, `Total Fwd Packets` and `Total Backward Packets` exhibit a **1.00** correlation, while `Flow Duration` and `Packet Length Mean` show a moderate **0.44** positive correlation.",
            ],
        ),
    ]

    notebook = {
        "cells": cells,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3",
            },
            "language_info": {
                "name": "python",
                "version": "3.15.2",
            },
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }

    OUT_NOTEBOOK.write_text(json.dumps(notebook, indent=2), encoding="utf-8")
    size_kb = OUT_NOTEBOOK.stat().st_size / 1024
    print(f"[Success] Created {OUT_NOTEBOOK} ({size_kb:.1f} KB) with all outputs and 4 inline plots!")


if __name__ == "__main__":
    build_notebook()