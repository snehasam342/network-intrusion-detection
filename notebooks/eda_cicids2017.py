from pathlib import Path
import matplotlib
matplotlib.use("Agg")  # Save plots cleanly without blocking the terminal
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns


DATA_DIR = Path("data")
OUTPUT_DIR = Path("notebooks")
PLOTS_DIR = OUTPUT_DIR / "plots"
REPORT_PATH = OUTPUT_DIR / "eda_report.txt"


def read_csv_safe(file_path: Path) -> pd.DataFrame:
    """Read a CIC-IDS2017 CSV file safely across UTF-8 and Windows encodings."""
    try:
        return pd.read_csv(file_path, encoding="utf-8", low_memory=False)
    except UnicodeDecodeError:
        return pd.read_csv(file_path, encoding="cp1252", low_memory=False)


def load_all_files(data_dir: Path) -> pd.DataFrame:
    """Load and combine all 8 CIC-IDS2017 CSV files."""
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir.resolve()}")

    frames = []
    for file_path in csv_files:
        df = read_csv_safe(file_path)
        # Strip hidden leading/trailing spaces in CIC-IDS2017 column headers
        df.columns = df.columns.str.strip()
        frames.append(df)
        print(f"[Loaded] {file_path.name:<52} | Rows: {len(df):>7,}")

    return pd.concat(frames, ignore_index=True)


def run_eda() -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    lines = []

    def log(text: str = "") -> None:
        print(text)
        lines.append(text)

    log("=" * 80)
    log("DAY 2: CIC-IDS2017 EXPLORATORY DATA ANALYSIS (EDA) REPORT")
    log("=" * 80)

    df = load_all_files(DATA_DIR)

    # 1. DATASET SHAPE
    log("\n1. DATASET SHAPE")
    log("-" * 80)
    log(f"Rows (Network Traffic Flows) : {df.shape[0]:,}")
    log(f"Columns (Features + Label)   : {df.shape[1]}")

    # 2. COLUMN NAMES & 3. DATA TYPES
    log("\n2 & 3. COLUMN NAMES AND DATA TYPES")
    log("-" * 80)
    dtype_summary = df.dtypes.value_counts()
    for dtype_name, count in dtype_summary.items():
        log(f"  {str(dtype_name):<15}: {count} columns")
    log("\nFull Column List:")
    for idx, (col, dtype) in enumerate(df.dtypes.items(), start=1):
        log(f"  {idx:>2}. {col:<42} | {dtype}")

    # 4. MISSING & INFINITE VALUES
    log("\n4. MISSING (NaN) AND INFINITE (+/-inf) VALUES")
    log("-" * 80)
    nan_per_col = df.isna().sum()
    nan_cols = nan_per_col[nan_per_col > 0]
    log(f"Total Missing (NaN) Values: {int(nan_per_col.sum()):,}")
    if not nan_cols.empty:
        for col, val in nan_cols.items():
            log(f"  [NaN] {col:<38}: {val:,}")

    numeric_cols = df.select_dtypes(include=[np.number]).columns
    inf_counts = {}
    for col in numeric_cols:
        c = int(np.isinf(df[col]).sum())
        if c > 0:
            inf_counts[col] = c
    log(f"Total Infinite (+/-inf) Values: {sum(inf_counts.values()):,}")
    for col, val in inf_counts.items():
        log(f"  [Inf] {col:<38}: {val:,}")

    # 5. DUPLICATE COUNT
    log("\n5. DUPLICATE ROWS COUNT")
    log("-" * 80)
    dup_count = int(df.duplicated().sum())
    dup_pct = (dup_count / len(df)) * 100
    log(f"Exact Duplicate Rows : {dup_count:,} ({dup_pct:.2f}% of dataset)")

    # Clean label text encoding artifacts (e.g., replacement character in Web Attack)
    df["Label"] = df["Label"].astype(str).str.replace("\ufffd", "-", regex=False).str.strip()

    # 6. TARGET CLASSES & 7. CLASS DISTRIBUTION
    log("\n6 & 7. TARGET CLASSES AND CLASS DISTRIBUTION")
    log("-" * 80)
    class_counts = df["Label"].value_counts()
    log(f"Total Unique Classes: {len(class_counts)}\n")
    for label, count in class_counts.items():
        pct = (count / len(df)) * 100
        log(f"  {label:<32} : {count:>9,}  ({pct:>6.2f}%)")

    benign_count = int((df["Label"] == "BENIGN").sum())
    attack_count = len(df) - benign_count
    log("\nBinary Split (Normal vs. Attack):")
    log(f"  BENIGN (Normal) : {benign_count:>9,} ({benign_count / len(df) * 100:.2f}%)")
    log(f"  ATTACK (All)    : {attack_count:>9,} ({attack_count / len(df) * 100:.2f}%)")

    # Replace +/-inf with NaN temporarily so statistics & plots compute cleanly
    clean_num_df = df.copy()
    clean_num_df[numeric_cols] = clean_num_df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    # 8. BASIC STATISTICS & 9. IMPORTANT FEATURE DISTRIBUTIONS
    important_features = [
        "Destination Port",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Packet Length Mean",
        "SYN Flag Count",
    ]
    available_features = [f for f in important_features if f in clean_num_df.columns]

    log("\n8 & 9. BASIC STATISTICS FOR KEY INTRUSION FEATURES")
    log("-" * 80)
    stats = clean_num_df[available_features].describe().T[["count", "mean", "std", "min", "50%", "max"]]
    log(stats.to_string())

    # Save full text report
    REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n[Saved] Full EDA text report -> {REPORT_PATH}")

    # 10. GENERATE USEFUL PLOTS
    sns.set_theme(style="whitegrid")

    # Plot 1: All 15 Traffic Classes (Log Scale)
    plt.figure(figsize=(12, 7))
    ax = sns.barplot(
        x=class_counts.values,
        y=class_counts.index,
        hue=class_counts.index,
        palette="viridis",
        legend=False,
    )
    ax.set_xscale("log")
    ax.set_title("CIC-IDS2017 Traffic Class Distribution (Log Scale)", fontsize=14, fontweight="bold")
    ax.set_xlabel("Number of Flows (Log Scale)")
    ax.set_ylabel("Traffic Label")
    for idx, val in enumerate(class_counts.values):
        ax.text(val * 1.15, idx, f"{val:,}", va="center", fontsize=9)
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / "01_class_distribution.png", dpi=150)
    plt.close()

    # Plot 2: Benign vs. Attack Traffic Split
    plt.figure(figsize=(7, 5))
    split_labels = ["BENIGN (Normal)", "ATTACK (Malicious)"]
    split_values = [benign_count, attack_count]
    bars = plt.bar(split_labels, split_values, color=["#2ecc71", "#e74c3c"], width=0.5)
    plt.title("Benign vs. Attack Network Flows", fontsize=13, fontweight="bold")
    plt.ylabel("Number of Flows")
    for bar, val in zip(bars, split_values):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            val + (max(split_values) * 0.02),
            f"{val:,}\n({val / len(df) * 100:.1f}%)",
            ha="center",
            fontsize=10,
            fontweight="bold",
        )
    plt.ylim(0, max(split_values) * 1.18)
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / "02_benign_vs_attack.png", dpi=150)
    plt.close()

    # Sample 100,000 rows for fast, representative feature distribution & correlation plots
    sample_df = clean_num_df.sample(n=min(100_000, len(clean_num_df)), random_state=42).copy()
    sample_df["Traffic_Type"] = np.where(sample_df["Label"] == "BENIGN", "BENIGN", "ATTACK")

    # Plot 3: Important Feature Distributions (Benign vs. Attack)
    dist_features = [
        f for f in ["Flow Duration", "Packet Length Mean", "Total Fwd Packets", "Destination Port"]
        if f in sample_df.columns
    ]
    fig, axes = plt.subplots(2, 2, figsize=(13, 9))
    for ax, feat in zip(axes.flat, dist_features):
        plot_data = sample_df[[feat, "Traffic_Type"]].dropna()
        # Clip extreme 99th percentile outliers so boxplots are easy to read
        upper_cap = plot_data[feat].quantile(0.99)
        plot_data = plot_data[plot_data[feat] <= upper_cap]
        sns.boxplot(
            data=plot_data,
            x="Traffic_Type",
            y=feat,
            hue="Traffic_Type",
            palette=["#2ecc71", "#e74c3c"],
            legend=False,
            ax=ax,
        )
        ax.set_title(f"{feat} (Benign vs. Attack)", fontsize=11, fontweight="bold")
        ax.set_xlabel("")
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / "03_important_feature_distributions.png", dpi=150)
    plt.close()

    # Plot 4: Correlation Heatmap of Key Features
    plt.figure(figsize=(10, 8))
    corr_matrix = sample_df[available_features].corr()
    sns.heatmap(corr_matrix, annot=True, fmt=".2f", cmap="coolwarm", linewidths=0.5)
    plt.title("Correlation Heatmap of Key Network Flow Features", fontsize=13, fontweight="bold")
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / "04_correlation_heatmap.png", dpi=150)
    plt.close()

    print(f"[Saved] 4 EDA plots saved inside -> {PLOTS_DIR}")
    print("\nDAY 2 EDA COMPLETE!")


if __name__ == "__main__":
    run_eda()