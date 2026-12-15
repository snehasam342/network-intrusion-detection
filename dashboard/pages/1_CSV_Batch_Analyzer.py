from __future__ import annotations

import math
import os
import random
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

from auth import require_login

st.set_page_config(
    page_title="CSV Batch Analyzer | Network IDS",
    page_icon="📂",
    layout="wide",
    initial_sidebar_state="expanded",
)

require_login()

DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")


def fetch_json(
    base_url: str, endpoint: str, params: dict[str, Any] | None = None
) -> tuple[dict[str, Any] | None, str | None]:
    """Perform a GET request against the FastAPI backend."""
    try:
        response = requests.get(
            f"{base_url.rstrip('/')}{endpoint}", params=params, timeout=10
        )
        response.raise_for_status()
        return response.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach FastAPI server at {base_url}. Start Uvicorn in Terminal 1 first."
    except Exception as exc:
        return None, f"API request failed ({endpoint}): {exc}"


def post_json(
    base_url: str, endpoint: str, payload: dict[str, Any]
) -> tuple[dict[str, Any] | None, str | None]:
    """Perform a POST request against the FastAPI backend."""
    try:
        response = requests.post(
            f"{base_url.rstrip('/')}{endpoint}", json=payload, timeout=15
        )
        response.raise_for_status()
        return response.json(), None
    except Exception as exc:
        return None, str(exc)


def sanitize_value(val: Any) -> float:
    """Convert CSV cell values into JSON-safe floats."""
    try:
        num = float(val)
        if math.isnan(num) or math.isinf(num):
            return 0.0
        return num
    except (TypeError, ValueError):
        return 0.0


def _set_col(row: dict[str, float], lookup: dict[str, str], name: str, value: float) -> None:
    """Assign a feature value by case-insensitive column name."""
    exact_key = lookup.get(name.strip().lower())
    if exact_key is not None:
        row[exact_key] = float(value)


def build_base_vector(feature_names: list[str], profile: str) -> dict[str, float]:
    """Create canonical 69-feature CIC-IDS2017 flow vectors."""
    row: dict[str, float] = {col: 0.0 for col in feature_names}
    lookup = {col.strip().lower(): col for col in feature_names}

    if profile == "BENIGN_DNS":
        _set_col(row, lookup, "Destination Port", 53)
        _set_col(row, lookup, "Flow Duration", 18500)
        _set_col(row, lookup, "Total Fwd Packets", 2)
        _set_col(row, lookup, "Total Backward Packets", 2)
        _set_col(row, lookup, "Total Length of Fwd Packets", 72)
        _set_col(row, lookup, "Total Length of Bwd Packets", 184)
        _set_col(row, lookup, "Fwd Packet Length Max", 36)
        _set_col(row, lookup, "Fwd Packet Length Min", 36)
        _set_col(row, lookup, "Fwd Packet Length Mean", 36.0)
        _set_col(row, lookup, "Bwd Packet Length Max", 92)
        _set_col(row, lookup, "Bwd Packet Length Min", 92)
        _set_col(row, lookup, "Bwd Packet Length Mean", 92.0)
        _set_col(row, lookup, "Min Packet Length", 36)
        _set_col(row, lookup, "Max Packet Length", 92)
        _set_col(row, lookup, "Packet Length Mean", 58.4)
        _set_col(row, lookup, "Packet Length Std", 30.7)
        _set_col(row, lookup, "Packet Length Variance", 940.8)
        _set_col(row, lookup, "Average Packet Size", 73.0)
        _set_col(row, lookup, "Avg Fwd Segment Size", 36.0)
        _set_col(row, lookup, "Avg Bwd Segment Size", 92.0)
        _set_col(row, lookup, "Subflow Fwd Packets", 2)
        _set_col(row, lookup, "Subflow Fwd Bytes", 72)
        _set_col(row, lookup, "Subflow Bwd Packets", 2)
        _set_col(row, lookup, "Subflow Bwd Bytes", 184)
        _set_col(row, lookup, "Flow Bytes/s", 13837.8)
        _set_col(row, lookup, "Flow Packets/s", 216.2)
        _set_col(row, lookup, "Fwd Header Length", 40)
        _set_col(row, lookup, "Bwd Header Length", 40)
        _set_col(row, lookup, "min_seg_size_forward", 20)
        _set_col(row, lookup, "Init_Win_bytes_forward", -1)
        _set_col(row, lookup, "Init_Win_bytes_backward", -1)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "BENIGN_HTTPS":
        _set_col(row, lookup, "Destination Port", 443)
        _set_col(row, lookup, "Flow Duration", 1450000)
        _set_col(row, lookup, "Total Fwd Packets", 10)
        _set_col(row, lookup, "Total Backward Packets", 12)
        _set_col(row, lookup, "Total Length of Fwd Packets", 1180)
        _set_col(row, lookup, "Total Length of Bwd Packets", 5420)
        _set_col(row, lookup, "Fwd Packet Length Max", 517)
        _set_col(row, lookup, "Fwd Packet Length Mean", 118.0)
        _set_col(row, lookup, "Fwd Packet Length Std", 174.2)
        _set_col(row, lookup, "Bwd Packet Length Max", 1460)
        _set_col(row, lookup, "Bwd Packet Length Mean", 451.7)
        _set_col(row, lookup, "Bwd Packet Length Std", 562.4)
        _set_col(row, lookup, "Max Packet Length", 1460)
        _set_col(row, lookup, "Packet Length Mean", 286.9)
        _set_col(row, lookup, "Packet Length Std", 448.1)
        _set_col(row, lookup, "Packet Length Variance", 200793.6)
        _set_col(row, lookup, "Average Packet Size", 300.0)
        _set_col(row, lookup, "Avg Fwd Segment Size", 118.0)
        _set_col(row, lookup, "Avg Bwd Segment Size", 451.7)
        _set_col(row, lookup, "Subflow Fwd Packets", 10)
        _set_col(row, lookup, "Subflow Fwd Bytes", 1180)
        _set_col(row, lookup, "Subflow Bwd Packets", 12)
        _set_col(row, lookup, "Subflow Bwd Bytes", 5420)
        _set_col(row, lookup, "Flow Bytes/s", 4551.7)
        _set_col(row, lookup, "Flow Packets/s", 15.17)
        _set_col(row, lookup, "Fwd Header Length", 212)
        _set_col(row, lookup, "Bwd Header Length", 252)
        _set_col(row, lookup, "min_seg_size_forward", 20)
        _set_col(row, lookup, "PSH Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 8192)
        _set_col(row, lookup, "Init_Win_bytes_backward", 65535)
        _set_col(row, lookup, "act_data_pkt_fwd", 4)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "FTP-Patator":
        _set_col(row, lookup, "Destination Port", 21)
        _set_col(row, lookup, "Flow Duration", 7500000)
        _set_col(row, lookup, "Total Fwd Packets", 9)
        _set_col(row, lookup, "Total Backward Packets", 13)
        _set_col(row, lookup, "Total Length of Fwd Packets", 106)
        _set_col(row, lookup, "Total Length of Bwd Packets", 188)
        _set_col(row, lookup, "Fwd Packet Length Max", 24)
        _set_col(row, lookup, "Fwd Packet Length Mean", 11.78)
        _set_col(row, lookup, "Fwd Packet Length Std", 9.8)
        _set_col(row, lookup, "Bwd Packet Length Max", 34)
        _set_col(row, lookup, "Bwd Packet Length Mean", 14.46)
        _set_col(row, lookup, "Bwd Packet Length Std", 13.9)
        _set_col(row, lookup, "Max Packet Length", 34)
        _set_col(row, lookup, "Packet Length Mean", 12.78)
        _set_col(row, lookup, "Packet Length Std", 12.3)
        _set_col(row, lookup, "Packet Length Variance", 151.3)
        _set_col(row, lookup, "Average Packet Size", 13.36)
        _set_col(row, lookup, "Avg Fwd Segment Size", 11.78)
        _set_col(row, lookup, "Avg Bwd Segment Size", 14.46)
        _set_col(row, lookup, "Subflow Fwd Packets", 9)
        _set_col(row, lookup, "Subflow Fwd Bytes", 106)
        _set_col(row, lookup, "Subflow Bwd Packets", 13)
        _set_col(row, lookup, "Subflow Bwd Bytes", 188)
        _set_col(row, lookup, "Flow Bytes/s", 39.2)
        _set_col(row, lookup, "Flow Packets/s", 2.93)
        _set_col(row, lookup, "Flow IAT Mean", 357142.8)
        _set_col(row, lookup, "Fwd IAT Total", 7500000)
        _set_col(row, lookup, "Fwd Header Length", 296)
        _set_col(row, lookup, "Bwd Header Length", 424)
        _set_col(row, lookup, "min_seg_size_forward", 32)
        _set_col(row, lookup, "PSH Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 29200)
        _set_col(row, lookup, "Init_Win_bytes_backward", 227)
        _set_col(row, lookup, "act_data_pkt_fwd", 6)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "PortScan":
        _set_col(row, lookup, "Destination Port", 22)
        _set_col(row, lookup, "Flow Duration", 48)
        _set_col(row, lookup, "Total Fwd Packets", 1)
        _set_col(row, lookup, "Total Backward Packets", 1)
        _set_col(row, lookup, "Total Length of Fwd Packets", 2)
        _set_col(row, lookup, "Total Length of Bwd Packets", 6)
        _set_col(row, lookup, "Fwd Packet Length Max", 2)
        _set_col(row, lookup, "Fwd Packet Length Min", 2)
        _set_col(row, lookup, "Fwd Packet Length Mean", 2.0)
        _set_col(row, lookup, "Bwd Packet Length Max", 6)
        _set_col(row, lookup, "Bwd Packet Length Min", 6)
        _set_col(row, lookup, "Bwd Packet Length Mean", 6.0)
        _set_col(row, lookup, "Min Packet Length", 2)
        _set_col(row, lookup, "Max Packet Length", 6)
        _set_col(row, lookup, "Packet Length Mean", 3.33)
        _set_col(row, lookup, "Packet Length Std", 2.31)
        _set_col(row, lookup, "Packet Length Variance", 5.33)
        _set_col(row, lookup, "Average Packet Size", 5.0)
        _set_col(row, lookup, "Avg Fwd Segment Size", 2.0)
        _set_col(row, lookup, "Avg Bwd Segment Size", 6.0)
        _set_col(row, lookup, "Subflow Fwd Packets", 1)
        _set_col(row, lookup, "Subflow Fwd Bytes", 2)
        _set_col(row, lookup, "Subflow Bwd Packets", 1)
        _set_col(row, lookup, "Subflow Bwd Bytes", 6)
        _set_col(row, lookup, "Flow Bytes/s", 166666.67)
        _set_col(row, lookup, "Flow Packets/s", 41666.67)
        _set_col(row, lookup, "Flow IAT Mean", 48.0)
        _set_col(row, lookup, "Flow IAT Max", 48.0)
        _set_col(row, lookup, "Fwd Header Length", 24)
        _set_col(row, lookup, "Bwd Header Length", 20)
        _set_col(row, lookup, "min_seg_size_forward", 24)
        _set_col(row, lookup, "PSH Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 1024)
        _set_col(row, lookup, "Init_Win_bytes_backward", 0)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "DDoS":
        _set_col(row, lookup, "Destination Port", 80)
        _set_col(row, lookup, "Flow Duration", 4500000)
        _set_col(row, lookup, "Total Fwd Packets", 4)
        _set_col(row, lookup, "Total Backward Packets", 5)
        _set_col(row, lookup, "Total Length of Fwd Packets", 24)
        _set_col(row, lookup, "Total Length of Bwd Packets", 11601)
        _set_col(row, lookup, "Fwd Packet Length Max", 6)
        _set_col(row, lookup, "Fwd Packet Length Min", 6)
        _set_col(row, lookup, "Fwd Packet Length Mean", 6.0)
        _set_col(row, lookup, "Bwd Packet Length Max", 5840)
        _set_col(row, lookup, "Bwd Packet Length Mean", 2320.2)
        _set_col(row, lookup, "Bwd Packet Length Std", 2594.5)
        _set_col(row, lookup, "Max Packet Length", 5840)
        _set_col(row, lookup, "Packet Length Mean", 1163.1)
        _set_col(row, lookup, "Packet Length Std", 2124.8)
        _set_col(row, lookup, "Packet Length Variance", 4514775.0)
        _set_col(row, lookup, "Average Packet Size", 1292.3)
        _set_col(row, lookup, "Avg Fwd Segment Size", 6.0)
        _set_col(row, lookup, "Avg Bwd Segment Size", 2320.2)
        _set_col(row, lookup, "Subflow Fwd Packets", 4)
        _set_col(row, lookup, "Subflow Fwd Bytes", 24)
        _set_col(row, lookup, "Subflow Bwd Packets", 5)
        _set_col(row, lookup, "Subflow Bwd Bytes", 11601)
        _set_col(row, lookup, "Flow Bytes/s", 2583.33)
        _set_col(row, lookup, "Flow Packets/s", 2.0)
        _set_col(row, lookup, "Flow IAT Mean", 562500.0)
        _set_col(row, lookup, "Fwd IAT Total", 4500000)
        _set_col(row, lookup, "Fwd Header Length", 80)
        _set_col(row, lookup, "Bwd Header Length", 112)
        _set_col(row, lookup, "min_seg_size_forward", 20)
        _set_col(row, lookup, "ACK Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 256)
        _set_col(row, lookup, "Init_Win_bytes_backward", 229)
        _set_col(row, lookup, "act_data_pkt_fwd", 3)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    return row


def blend_vectors(
    vec_a: dict[str, float], vec_b: dict[str, float], alpha: float, keep_port_from_b: bool = True
) -> dict[str, float]:
    """Interpolate between benign vector A and attack vector B at weight alpha."""
    out: dict[str, float] = {}
    for k, val_a in vec_a.items():
        val_b = vec_b.get(k, 0.0)
        if keep_port_from_b and k.strip().lower() == "destination port":
            out[k] = val_b
        else:
            out[k] = round((1.0 - alpha) * val_a + alpha * val_b, 4)
    return out


def jitter_vector(vec: dict[str, float], rng: random.Random) -> dict[str, float]:
    """Apply subtle +/- 0.4% variation to continuous metrics while preserving discrete ports/flags."""
    jittered: dict[str, float] = {}
    for k, v in vec.items():
        kl = k.strip().lower()
        if "port" in kl or "flag" in kl or v in {0.0, -1.0, 1.0, 2.0}:
            jittered[k] = v
        else:
            jittered[k] = round(v * rng.uniform(0.996, 1.004), 4)
    return jittered


def generate_calibrated_flows(
    api_base_url: str,
    expected_features: list[str],
    uses_features_wrapper: bool,
    scenario: str,
    total_rows: int,
) -> list[dict[str, float]]:
    """Build and verify flows against /predict to match requested risk tier proportions."""
    rng = random.Random()
    dns_vec = build_base_vector(expected_features, "BENIGN_DNS")
    https_vec = build_base_vector(expected_features, "BENIGN_HTTPS")
    ftp_vec = build_base_vector(expected_features, "FTP-Patator")
    scan_vec = build_base_vector(expected_features, "PortScan")
    ddos_vec = build_base_vector(expected_features, "DDoS")

    if scenario.startswith("Normal"):
        return [
            jitter_vector(dns_vec if i % 2 == 0 else https_vec, rng)
            for i in range(total_rows)
        ]

    if scenario.startswith("Mixed"):
        target_medium = max(1, round(total_rows * 6 / 15))
        target_high = max(1, round(total_rows * 3 / 15))
        target_normal = max(0, total_rows - target_medium - target_high)
    else:
        target_medium = max(1, round(total_rows * 2 / 3))
        target_high = total_rows - target_medium
        target_normal = 0

    medium_pool: list[dict[str, float]] = []
    high_pool: list[dict[str, float]] = []
    normal_pool: list[dict[str, float]] = [dns_vec, https_vec]

    probe_candidates: list[dict[str, float]] = [ftp_vec, scan_vec]
    for alpha in [0.92, 0.85, 0.78, 0.72, 0.66, 0.60, 0.54, 0.48, 0.42, 0.36, 0.30]:
        probe_candidates.append(blend_vectors(https_vec, ftp_vec, alpha))
        probe_candidates.append(blend_vectors(dns_vec, scan_vec, alpha))
    for alpha in [0.65, 0.55, 0.45, 0.35]:
        probe_candidates.append(blend_vectors(https_vec, ddos_vec, alpha))

    for cand in probe_candidates:
        if len(medium_pool) >= target_medium and len(high_pool) >= target_high:
            break
        payload = {"features": cand} if uses_features_wrapper else cand
        resp, err = post_json(api_base_url, "/predict", payload)
        if resp and not err:
            risk = str(resp.get("risk", "")).upper()
            if risk == "MEDIUM" and len(medium_pool) < target_medium:
                medium_pool.append(cand)
            elif risk == "HIGH" and len(high_pool) < target_high:
                high_pool.append(cand)

    if not medium_pool:
        medium_pool = [blend_vectors(https_vec, ftp_vec, 0.55)]
    if not high_pool:
        high_pool = [ftp_vec, scan_vec]

    final_rows: list[dict[str, float]] = []
    for i in range(target_medium):
        final_rows.append(jitter_vector(medium_pool[i % len(medium_pool)], rng))
    for i in range(target_high):
        final_rows.append(jitter_vector(high_pool[i % len(high_pool)], rng))
    for i in range(target_normal):
        final_rows.append(jitter_vector(normal_pool[i % len(normal_pool)], rng))

    rng.shuffle(final_rows)
    return final_rows


# --- Sidebar: Backend Health Check ---
with st.sidebar:
    st.header("🛡️ SOC Control Panel")
    api_base_url = st.text_input("FastAPI Backend URL", value=DEFAULT_API_URL)
    health_data, health_err = fetch_json(api_base_url, "/health")
    if health_data and health_data.get("status") == "healthy":
        feature_count = health_data.get("expected_feature_count", 69)
        st.success(f"API Healthy • {feature_count} Features Loaded")
    else:
        st.error(health_err or "FastAPI backend offline.")

# --- Main Page Header ---
st.title("📂 CSV File Upload & Batch Intrusion Analyzer")
st.caption(
    "Upload recorded network flow telemetry (.csv) to scan every record through the 69-feature Random Forest detection engine."
)

if not health_data:
    st.warning("Start the FastAPI backend (`uvicorn src.api.main:app --reload`) before scanning CSV files.")
    st.stop()

model_info, _ = fetch_json(api_base_url, "/model-info")
sample_probe, _ = fetch_json(api_base_url, "/sample-request")
uses_features_wrapper = bool(
    isinstance(sample_probe, dict) and isinstance(sample_probe.get("features"), dict)
)

expected_features: list[str] = []
if model_info:
    raw_features = model_info.get("feature_names") or model_info.get("features") or []
    expected_features = [str(f).strip() for f in raw_features]
if not expected_features and isinstance(sample_probe, dict):
    probe_dict = sample_probe["features"] if uses_features_wrapper else sample_probe
    expected_features = [str(k).strip() for k in probe_dict.keys()]

# --- Section 1: Sample CSV Generator ---
with st.expander("🧪 Step 1: Generate & Download a Test Network Traffic CSV", expanded=True):
    st.write(
        "Pick a traffic scenario below (default 15 rows generates **6 Medium**, **3 High**, and **6 Normal** flows), download the CSV, and upload it in Step 2."
    )
    gen_col1, gen_col2, gen_col3 = st.columns([2, 1.3, 1.2])
    with gen_col1:
        scenario = st.selectbox(
            "Traffic Scenario",
            options=[
                "Mixed Traffic (6 Medium, 3 High, 6 Normal)",
                "Cyberattacks Only (Medium & High Severity)",
                "Normal Traffic Only (BENIGN)",
            ],
        )
    with gen_col2:
        sample_rows_count = st.slider(
            "Number of rows", min_value=10, max_value=40, value=15, step=5
        )
    with gen_col3:
        st.write("")
        generate_clicked = st.button("⚡ Generate Sample CSV", use_container_width=True)

    if generate_clicked and expected_features:
        with st.spinner("Calibrating 69-feature network flows..."):
            generated_records = generate_calibrated_flows(
                api_base_url=api_base_url,
                expected_features=expected_features,
                uses_features_wrapper=uses_features_wrapper,
                scenario=scenario,
                total_rows=sample_rows_count,
            )

        sample_df = pd.DataFrame(generated_records)
        file_tag = (
            "mixed_network_flows.csv"
            if scenario.startswith("Mixed")
            else "cyberattack_flows.csv"
            if scenario.startswith("Cyberattacks")
            else "normal_network_flows.csv"
        )
        st.session_state["generated_sample_csv"] = sample_df.to_csv(index=False).encode("utf-8")
        st.session_state["generated_sample_name"] = file_tag
        st.success(f"Ready: `{file_tag}` ({len(sample_df)} rows, {len(sample_df.columns)} features). Click Download below.")

    if "generated_sample_csv" in st.session_state:
        st.download_button(
            label=f"⬇️ Download {st.session_state.get('generated_sample_name', 'mixed_network_flows.csv')}",
            data=st.session_state["generated_sample_csv"],
            file_name=st.session_state.get("generated_sample_name", "mixed_network_flows.csv"),
            mime="text/csv",
            type="primary",
        )

st.divider()

# --- Section 2: Upload & Schema Verification ---
st.subheader("📤 Step 2: Upload & Scan CSV File")
uploaded_file = st.file_uploader(
    "Upload Network Flow Telemetry (.csv)",
    type=["csv"],
    help="Upload any CSV containing the 69 CIC-IDS2017 flow features.",
)

if uploaded_file is not None:
    file_sig = f"{uploaded_file.name}_{uploaded_file.size}"
    if st.session_state.get("last_uploaded_sig") != file_sig:
        st.session_state["last_uploaded_sig"] = file_sig
        st.session_state.pop("csv_batch_results", None)

    try:
        raw_df = pd.read_csv(uploaded_file)
        raw_df.columns = [str(col).strip() for col in raw_df.columns]
    except Exception as exc:
        st.error(f"Could not read the uploaded CSV file: {exc}")
        st.stop()

    if raw_df.empty:
        st.warning("The uploaded CSV file has 0 rows.")
        st.stop()

    if expected_features:
        missing_cols = [col for col in expected_features if col not in raw_df.columns]
        if missing_cols:
            st.error(
                f"Schema Mismatch: Missing {len(missing_cols)} of {len(expected_features)} required flow features. "
                f"Examples: {', '.join(missing_cols[:8])}"
            )
            st.stop()
        feature_cols = expected_features
    else:
        feature_cols = [
            c for c in raw_df.columns if c.lower() not in {"label", "attack_type", "source_ip", "destination_ip"}
        ]

    st.success(
        f"Schema Verified: `{uploaded_file.name}` matched all {len(feature_cols)} required flow features ({len(raw_df):,} rows)."
    )

    with st.expander("👀 Preview Uploaded Dataset (First 10 Rows)", expanded=True):
        st.dataframe(raw_df.head(10), use_container_width=True)

    ctrl_col1, ctrl_col2 = st.columns([2, 1])
    with ctrl_col1:
        max_limit = min(len(raw_df), 500)
        rows_to_scan = (
            st.slider(
                "Rows to analyze in this batch",
                min_value=1,
                max_value=max_limit,
                value=min(len(raw_df), 50),
            )
            if max_limit > 1
            else 1
        )
    with ctrl_col2:
        st.write("")
        analyze_clicked = st.button("🚀 Analyze CSV Flows", type="primary", use_container_width=True)

    if analyze_clicked:
        subset_df = raw_df.head(rows_to_scan).copy()
        progress_bar = st.progress(0, text="Starting batch intrusion scan...")
        results: list[dict[str, Any]] = []
        errors_count = 0

        label_col = next(
            (c for c in subset_df.columns if c.lower() in {"label", "attack_type", "class"}),
            None,
        )

        for idx, (_, row) in enumerate(subset_df.iterrows(), start=1):
            clean_features = {col: sanitize_value(row[col]) for col in feature_cols}
            payload = {"features": clean_features} if uses_features_wrapper else clean_features
            pred_resp, pred_err = post_json(api_base_url, "/predict", payload)

            if pred_resp and not pred_err:
                alert_obj = pred_resp.get("alert") or {}
                record: dict[str, Any] = {
                    "Row #": idx,
                    "Prediction": pred_resp.get("prediction", "Unknown"),
                    "Detected Class": pred_resp.get("detected_class", "Unknown"),
                    "Risk Level": pred_resp.get("risk", "LOW"),
                    "Confidence (%)": round(float(pred_resp.get("confidence", 0.0)) * 100, 2),
                    "Malicious Prob (%)": round(
                        float(pred_resp.get("malicious_probability", 0.0)) * 100, 2
                    ),
                    "Latency (ms)": round(float(pred_resp.get("latency_ms", 0.0)), 2),
                    "Alert ID": alert_obj.get("alert_id", "—"),
                }
                if label_col is not None:
                    record["Actual CSV Label"] = str(row[label_col])
                results.append(record)
            else:
                errors_count += 1

            progress_bar.progress(
                idx / rows_to_scan,
                text=f"Analyzing flow {idx} of {rows_to_scan} via FastAPI...",
            )

        progress_bar.empty()

        if errors_count:
            st.warning(f"{errors_count} rows could not be scored due to API errors.")

        if results:
            results_df = pd.DataFrame(results)
            st.session_state["csv_batch_results"] = results_df

# --- Section 3: Batch Analysis Results & Export ---
if "csv_batch_results" in st.session_state:
    res_df: pd.DataFrame = st.session_state["csv_batch_results"]
    st.divider()
    st.subheader("📊 Batch Scan Executive Summary")

    total_scanned = len(res_df)
    malicious_count = int((res_df["Prediction"] == "Malicious").sum())
    benign_count = total_scanned - malicious_count
    avg_conf = float(res_df["Confidence (%)"].mean())

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Flows Analyzed", f"{total_scanned}")
    m2.metric("Normal Traffic (BENIGN)", f"{benign_count}")
    m3.metric("Malicious Threats Detected", f"{malicious_count}")
    m4.metric("Average AI Confidence", f"{avg_conf:.1f}%")

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        class_counts = res_df["Detected Class"].value_counts().reset_index()
        class_counts.columns = ["Traffic / Attack Class", "Count"]
        fig_classes = px.bar(
            class_counts,
            x="Count",
            y="Traffic / Attack Class",
            orientation="h",
            title="Detected Traffic & Attack Categories",
            color="Traffic / Attack Class",
            text="Count",
        )
        fig_classes.update_layout(showlegend=False, height=340)
        st.plotly_chart(fig_classes, use_container_width=True)

    with chart_col2:
        risk_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        risk_counts = (
            res_df["Risk Level"]
            .value_counts()
            .reindex(risk_order, fill_value=0)
            .reset_index()
        )
        risk_counts.columns = ["Risk Tier", "Count"]
        fig_risk = px.bar(
            risk_counts,
            x="Risk Tier",
            y="Count",
            title="Threat Severity Distribution",
            color="Risk Tier",
            color_discrete_map={
                "LOW": "#2ecc71",
                "MEDIUM": "#f1c40f",
                "HIGH": "#e67e22",
                "CRITICAL": "#e74c3c",
            },
            text="Count",
        )
        fig_risk.update_layout(showlegend=False, height=340)
        st.plotly_chart(fig_risk, use_container_width=True)

    st.subheader("📋 Row-by-Row Prediction Results")
    filter_choice = st.radio(
        "Filter records:",
        options=["All Flows", "Malicious Only", "Normal Only"],
        horizontal=True,
    )

    filtered_df = res_df
    if filter_choice == "Malicious Only":
        filtered_df = res_df[res_df["Prediction"] == "Malicious"]
    elif filter_choice == "Normal Only":
        filtered_df = res_df[res_df["Prediction"] == "Normal"]

    st.dataframe(filtered_df, use_container_width=True, hide_index=True)

    export_bytes = res_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="📥 Download Scored Analysis Report (.csv)",
        data=export_bytes,
        file_name="intrusion_batch_analysis_report.csv",
        mime="text/csv",
        type="primary",
    )