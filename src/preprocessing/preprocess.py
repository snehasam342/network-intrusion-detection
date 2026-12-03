import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler


RAW_DATA_DIR = Path("data")
PROCESSED_DIR = Path("data") / "processed"
ARTIFACTS_DIR = Path("artifacts")


def read_csv_safe(file_path: Path) -> pd.DataFrame:
    """Read a CIC-IDS2017 CSV file safely across UTF-8 and Windows encodings."""
    try:
        return pd.read_csv(file_path, encoding="utf-8", low_memory=False)
    except UnicodeDecodeError:
        return pd.read_csv(file_path, encoding="cp1252", low_memory=False)


def load_raw_data(data_dir: Path = RAW_DATA_DIR) -> pd.DataFrame:
    """Load and concatenate all CIC-IDS2017 CSV files."""
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in '{data_dir.resolve()}'.")

    frames = []
    for file_path in csv_files:
        df = read_csv_safe(file_path)
        df.columns = df.columns.str.strip()
        frames.append(df)
        print(f"  [Loaded] {file_path.name:<52} | Rows: {len(df):>7,}")

    combined = pd.concat(frames, ignore_index=True)
    print(f"\n[Step 1] Raw combined shape: {combined.shape[0]:,} rows x {combined.shape[1]} columns")
    return combined


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    """Standardize headers/labels, drop duplicate columns, and sanitize invalid values."""
    df = df.copy()

    # Normalize label text (fix encoding hyphen artifact)
    df["Label"] = (
        df["Label"]
        .astype(str)
        .str.replace("\ufffd", "-", regex=False)
        .str.strip()
    )

    # Drop repeated header column discovered during EDA
    if "Fwd Header Length.1" in df.columns:
        df = df.drop(columns=["Fwd Header Length.1"])
        print("[Step 2] Dropped repeated column: 'Fwd Header Length.1'")

    # Replace +/- infinity with NaN across all numeric columns
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    # Sanitize impossible negative flow duration / rate artifacts
    for col in ["Flow Duration", "Flow Bytes/s", "Flow Packets/s"]:
        if col in df.columns:
            neg_count = int((df[col] < 0).sum())
            if neg_count > 0:
                df.loc[df[col] < 0, col] = np.nan
                print(f"[Step 2] Replaced {neg_count:,} negative values in '{col}' with NaN")

    return df


def remove_duplicates(df: pd.DataFrame) -> pd.DataFrame:
    """Remove exact duplicate network flow rows."""
    before = len(df)
    df_dedup = df.drop_duplicates().reset_index(drop=True)
    removed = before - len(df_dedup)
    print(f"[Step 3] Removed {removed:,} duplicate rows -> {len(df_dedup):,} unique rows remaining")
    return df_dedup


def encode_target(df: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray, np.ndarray, LabelEncoder]:
    """Separate features and encode multi-class and binary target labels."""
    X = df.drop(columns=["Label"])
    y_raw = df["Label"]

    label_encoder = LabelEncoder()
    y_multiclass = label_encoder.fit_transform(y_raw)
    y_binary = np.where(y_raw == "BENIGN", 0, 1).astype(np.int64)

    print(f"[Step 4] Encoded {len(label_encoder.classes_)} target classes + binary (0=BENIGN, 1=ATTACK)")
    return X, y_multiclass, y_binary, label_encoder


def select_features(
    X_train: pd.DataFrame, X_test: pd.DataFrame
) -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """Drop constant (zero-variance) features determined strictly from training data."""
    # Keep only numeric columns and drop columns with <= 1 unique non-null value
    numeric_cols = X_train.select_dtypes(include=[np.number]).columns.tolist()
    X_train_num = X_train[numeric_cols]
    X_test_num = X_test[numeric_cols]

    constant_cols = [col for col in numeric_cols if X_train_num[col].nunique(dropna=True) <= 1]
    selected_cols = [col for col in numeric_cols if col not in constant_cols]

    print(
        f"[Step 6] Dropped {len(constant_cols)} constant columns -> "
        f"{len(selected_cols)} informative features selected"
    )
    if constant_cols:
        print(f"         Dropped: {constant_cols}")

    return X_train_num[selected_cols], X_test_num[selected_cols], selected_cols


def build_preprocessing_pipeline() -> Pipeline:
    """Build a Scikit-Learn pipeline for median imputation and standard scaling."""
    return Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )


def run_preprocessing_pipeline(
    raw_dir: Path = RAW_DATA_DIR,
    processed_dir: Path = PROCESSED_DIR,
    artifacts_dir: Path = ARTIFACTS_DIR,
    test_size: float = 0.20,
    random_state: int = 42,
) -> dict:
    """Execute the full end-to-end Day 3 preprocessing pipeline and save outputs."""
    print("=" * 80)
    print("DAY 3: RUNNING CIC-IDS2017 DATA PREPROCESSING PIPELINE")
    print("=" * 80)

    # 1. Load raw data
    df = load_raw_data(raw_dir)

    # 2. Clean invalid values and redundant header
    df = clean_data(df)

    # 3. Remove duplicate rows
    df = remove_duplicates(df)

    # 4. Encode target labels
    X, y_multi, y_bin, label_encoder = encode_target(df)

    # 5. Stratified Train/Test Split (BEFORE fitting imputer/scaler to prevent leakage)
    X_train_df, X_test_df, y_train, y_test, y_train_bin, y_test_bin = train_test_split(
        X,
        y_multi,
        y_bin,
        test_size=test_size,
        random_state=random_state,
        stratify=y_multi,
    )
    print(
        f"[Step 5] Stratified Train/Test Split ({int((1 - test_size) * 100)}/{int(test_size * 100)}): "
        f"Train = {len(X_train_df):,} | Test = {len(X_test_df):,}"
    )

    # 6. Feature selection (drop zero-variance features)
    X_train_sel, X_test_sel, selected_features = select_features(X_train_df, X_test_df)

    # 7. Fit imputer + scaler on training split only, transform both splits
    pipeline = build_preprocessing_pipeline()
    X_train_scaled = pipeline.fit_transform(X_train_sel).astype(np.float32)
    X_test_scaled = pipeline.transform(X_test_sel).astype(np.float32)

    nan_remaining = int(np.isnan(X_train_scaled).sum() + np.isnan(X_test_scaled).sum())
    inf_remaining = int(np.isinf(X_train_scaled).sum() + np.isinf(X_test_scaled).sum())
    print(
        f"[Step 7] Imputed & Scaled features (float32) | "
        f"Remaining NaN: {nan_remaining} | Remaining Inf: {inf_remaining}"
    )

    # 8. Save processed datasets and reusable pipeline artifacts
    processed_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    dataset_file = processed_dir / "cicids2017_processed.npz"
    np.savez_compressed(
        dataset_file,
        X_train=X_train_scaled,
        X_test=X_test_scaled,
        y_train=y_train,
        y_test=y_test,
        y_train_binary=y_train_bin,
        y_test_binary=y_test_bin,
    )

    pipeline_file = artifacts_dir / "preprocessing_pipeline.joblib"
    encoder_file = artifacts_dir / "label_encoder.joblib"
    metadata_file = artifacts_dir / "feature_metadata.json"

    joblib.dump(pipeline, pipeline_file)
    joblib.dump(label_encoder, encoder_file)

    metadata = {
        "num_features": len(selected_features),
        "selected_features": selected_features,
        "num_classes": len(label_encoder.classes_),
        "class_mapping": {
            int(idx): str(name) for idx, name in enumerate(label_encoder.classes_)
        },
        "train_samples": int(X_train_scaled.shape[0]),
        "test_samples": int(X_test_scaled.shape[0]),
    }
    metadata_file.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print("\n" + "-" * 80)
    print("SAVED ARTIFACTS & PROCESSED DATA")
    print("-" * 80)
    print(f"  Processed Arrays : {dataset_file} ({dataset_file.stat().st_size / (1024**2):.1f} MB)")
    print(f"  Fitted Pipeline  : {pipeline_file}")
    print(f"  Label Encoder    : {encoder_file}")
    print(f"  Feature Metadata : {metadata_file}")
    print("=" * 80)
    print("DAY 3 PREPROCESSING COMPLETE — READY FOR ML!")

    return metadata


if __name__ == "__main__":
    run_preprocessing_pipeline()