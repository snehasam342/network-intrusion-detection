import io
import math
import os
from pathlib import Path
import random
import re
import sys
from typing import Any

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
DATA_DIR = Path("data")

st.set_page_config(
    page_title="CSV Batch Analyzer | Network IDS",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

from auth import require_login

require_login()


def fetch_json(
    base_url: str,
    endpoint: str,
    params: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Perform a GET request against the FastAPI backend."""
    try:
        response = requests.get(f"{base_url.rstrip('/')}{endpoint}", params=params, timeout=10)
        response.raise_for_status()
        return response.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach FastAPI server at {base_url}."
    except requests.exceptions.HTTPError as exc:
        return None, f"API returned HTTP {exc.response.status_code}: {exc.response.text}"
    except Exception as exc:
        return None, f"Request failed: {exc}"


def post_prediction(
    base_url: str,
    features: dict[str, float | int],
    source: str = "csv-batch-analyzer",
    log_alert: bool = True,
) -> tuple[dict[str, Any] | None, str | None]:
    """Send one network flow record to FastAPI POST /predict."""
    payload = {
        "features": features,
        "source": source,
        "log_alert": log_alert,
    }
    try:
        response = requests.post(f"{base_url.rstrip('/')}/predict", json=payload, timeout=15)
        response.raise_for_status()
        return response.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach FastAPI server at {base_url}."
    except requests.exceptions.HTTPError as exc:
        return None, f"Prediction error ({exc.response.status_code}): {exc.response.text}"
    except Exception as exc:
        return None, f"Prediction failed: {exc}"


def _clean_record(rec: dict[str, Any]) -> dict[str, float]:
    """Convert a row dictionary into clean JSON-safe Python floats."""
    cleaned: dict[str, float] = {}
    for k, v in rec.items():
        try:
            val = float(v)
            cleaned[k] = 0.0 if (math.isnan(val) or math.isinf(val)) else round(val, 4)
        except (TypeError, ValueError):
            cleaned[k] = 0.0
    return cleaned


def _find_builtin_csv() -> Path | None:
    """Locate data/sample_traffic.csv or fall back to the first CSV in data/."""
    if not DATA_DIR.exists():
        return None
    preferred = DATA_DIR / "sample_traffic.csv"
    if preferred.exists():
        return preferred
    csv_files = sorted(DATA_DIR.rglob("*.csv"))
    return csv_files[0] if csv_files else None


@st.cache_data(show_spinner=False)
def load_csv_from_path(file_path: str) -> pd.DataFrame:
    df = pd.read_csv(file_path, nrows=50_000, low_memory=False)
    df.columns = [str(c).strip() for c in df.columns]
    return df


@st.cache_data(show_spinner=False)
def load_csv_from_bytes(file_bytes: bytes) -> pd.DataFrame:
    df = pd.read_csv(io.BytesIO(file_bytes), nrows=50_000, low_memory=False)
    df.columns = [str(c).strip() for c in df.columns]
    return df


def _get_critical_candidates(class_names: list[str], critical_rule: str = "") -> list[str]:
    """Prioritize attack classes likely to trigger CRITICAL risk."""
    rule_lower = critical_rule.lower()
    rule_matches: list[str] = []
    known_critical: list[str] = []
    other_hints: list[str] = []

    for cls in class_names:
        cls_lower = cls.lower()
        if rule_lower and len(cls_lower) >= 3 and re.search(rf"\b{re.escape(cls_lower)}\b", rule_lower):
            rule_matches.append(cls)
        elif any(tok in cls_lower for tok in ("ddos", "bot", "xss")):
            known_critical.append(cls)
        elif any(tok in cls_lower for tok in ("infiltration", "heartbleed", "sql")):
            other_hints.append(cls)

    random.shuffle(rule_matches)
    random.shuffle(known_critical)
    random.shuffle(other_hints)

    ordered: list[str] = []
    for cls in rule_matches + known_critical + other_hints:
        if cls not in ordered:
            ordered.append(cls)
    return ordered


def _pick_indices(pool: list[int], count: int) -> list[int]:
    """Sample row indices without replacement when possible."""
    if not pool or count <= 0:
        return []
    if count <= len(pool):
        return random.sample(pool, count)
    picked = list(pool)
    picked.extend(random.choices(pool, k=count - len(pool)))
    return picked


def select_batch_rows(
    df: pd.DataFrame,
    feature_list: list[str],
    max_rows: int,
    balanced: bool,
    critical_rule: str = "",
) -> tuple[list[tuple[int, dict[str, float], str | None]], list[str]]:
    """Select flows to analyze, using balanced multi-class sampling when labels exist."""
    label_col = next((c for c in df.columns if c.lower() == "label"), None)
    available_attack_classes: list[str] = []

    feats = (
        df[feature_list]
        .apply(pd.to_numeric, errors="coerce")
        .replace([float("inf"), float("-inf")], 0.0)
        .fillna(0.0)
    )

    if label_col is not None and balanced:
        labels = df[label_col].astype(str).str.strip()
        benign_idx = df.index[labels == "BENIGN"].tolist()
        attack_buckets: dict[str, list[int]] = {}
        for lbl, grp in df.groupby(labels):
            lbl_str = str(lbl).strip()
            if lbl_str and lbl_str != "BENIGN" and lbl_str.lower() != "nan":
                attack_buckets[lbl_str] = grp.index.tolist()

        available_attack_classes = sorted(attack_buckets.keys())
        target_total = min(max_rows, len(df))
        chosen_indices: list[int] = []

        if benign_idx and available_attack_classes:
            normal_ratio = random.uniform(0.32, 0.38)
            normal_count = max(1, min(target_total - 1, round(target_total * normal_ratio)))
            attack_count = target_total - normal_count
        elif benign_idx:
            normal_count, attack_count = target_total, 0
        else:
            normal_count, attack_count = 0, target_total

        if attack_count > 0 and available_attack_classes:
            critical_priority = _get_critical_candidates(available_attack_classes, critical_rule)
            other_classes = [c for c in available_attack_classes if c not in critical_priority]
            random.shuffle(other_classes)
            prioritized = critical_priority + other_classes

            if attack_count >= 5:
                min_extra = max(2, round(attack_count * 0.35))
            elif attack_count >= 3:
                min_extra = 1
            else:
                min_extra = 0

            distinct_count = min(len(available_attack_classes), attack_count - min_extra)
            extra_slots = attack_count - distinct_count
            chosen_classes = prioritized[:distinct_count]

            used_per_class: dict[str, set[int]] = {}
            for cls in chosen_classes:
                idx = random.choice(attack_buckets[cls])
                chosen_indices.append(idx)
                used_per_class[cls] = {idx}

            if extra_slots > 0:
                non_critical = [c for c in chosen_classes if c not in critical_priority[:3]]
                hotspot_pool = non_critical if non_critical else list(chosen_classes)
                random.shuffle(hotspot_pool)
                hotspot_targets = hotspot_pool[:3]
                weight_pattern = [5.0, 3.0, 1.5]
                weights = [weight_pattern[i] for i in range(len(hotspot_targets))]

                for cls in random.choices(hotspot_targets, weights=weights, k=extra_slots):
                    remaining = [i for i in attack_buckets[cls] if i not in used_per_class.get(cls, set())]
                    idx = random.choice(remaining) if remaining else random.choice(attack_buckets[cls])
                    chosen_indices.append(idx)
                    used_per_class.setdefault(cls, set()).add(idx)

        if normal_count > 0:
            chosen_indices.extend(_pick_indices(benign_idx, normal_count))

        random.shuffle(chosen_indices)
    else:
        if len(df) <= max_rows:
            chosen_indices = df.index.tolist()
        else:
            step = (len(df) - 1) / max(1, max_rows - 1)
            positions = sorted({round(i * step) for i in range(max_rows)})
            chosen_indices = [df.index[pos] for pos in positions]

        if label_col is not None:
            labels = df[label_col].astype(str).str.strip()
            available_attack_classes = sorted(
                {str(x) for x in labels.unique() if x and x != "BENIGN" and x.lower() != "nan"}
            )

    selected: list[tuple[int, dict[str, float], str | None]] = []
    for row_num, idx in enumerate(chosen_indices, start=1):
        rec = _clean_record(feats.loc[idx].to_dict())
        true_lbl = str(df.loc[idx, label_col]).strip() if label_col is not None else None
        selected.append((row_num, rec, true_lbl))

    return selected, available_attack_classes


# --- Sidebar Controls ---
st.sidebar.title("🛡️ SOC Control Panel")
api_url = st.sidebar.text_input("FastAPI Backend URL", value=DEFAULT_API_URL)

health_data, health_err = fetch_json(api_url, "/health")
model_info, model_err = fetch_json(api_url, "/model-info")

if health_err:
    st.sidebar.error("API Offline")
else:
    st.sidebar.success(
        f"API Healthy • {health_data.get('expected_feature_count', 0)} Features Loaded"
    )

# --- Main Page ---
st.title("📊 CSV Batch Analyzer")
st.caption("Upload a network flow CSV (or scan the built-in sample dataset) via FastAPI POST /predict")

if health_err:
    st.error(
        f"**Backend Connection Error:** {health_err}\n\n"
        "Make sure the FastAPI server is online before running a batch scan."
    )
    st.stop()

selected_feats: list[str] = list(model_info.get("selected_features", [])) if model_info else []
risk_policy = model_info.get("risk_policy") if (model_info and isinstance(model_info.get("risk_policy"), dict)) else {}
critical_rule = str(risk_policy.get("CRITICAL", ""))

builtin_csv = _find_builtin_csv()
source_options = (
    ["Use Built-in sample_traffic.csv", "Upload Custom CSV"]
    if builtin_csv is not None
    else ["Upload Custom CSV"]
)
source_mode = st.radio("Traffic Data Source", options=source_options, horizontal=True)

df_input: pd.DataFrame | None = None
dataset_name = ""

if source_mode == "Use Built-in sample_traffic.csv" and builtin_csv is not None:
    try:
        df_input = load_csv_from_path(str(builtin_csv))
        dataset_name = builtin_csv.name
        st.caption(f"Loaded **`{dataset_name}`** ({len(df_input):,} flows available).")
    except Exception as exc:
        st.error(f"Could not read `{builtin_csv.name}`: {exc}")
else:
    uploaded_file = st.file_uploader("Upload Network Traffic CSV", type=["csv"])
    if uploaded_file is not None:
        try:
            df_input = load_csv_from_bytes(uploaded_file.getvalue())
            dataset_name = uploaded_file.name
            st.caption(f"Uploaded **`{dataset_name}`** ({len(df_input):,} flows loaded).")
        except Exception as exc:
            st.error(f"Could not parse uploaded CSV: {exc}")

ctrl_col1, ctrl_col2 = st.columns([2, 3])
with ctrl_col1:
    max_rows = st.slider(
        "Flows to Analyze",
        min_value=10,
        max_value=100,
        value=25,
        step=5,
        help="20–40 flows finish quickly on Render Free while showing rich multi-class variety.",
    )
with ctrl_col2:
    use_balanced = st.checkbox(
        "Balanced multi-class sampling (mix Normal, varied attacks & CRITICAL risk)",
        value=True,
    )

run_disabled = df_input is None or not selected_feats
if st.button("🚀 Run Batch Analysis", width="stretch", disabled=run_disabled):
    missing_feats = [f for f in selected_feats if f not in df_input.columns]
    if missing_feats:
        st.error(
            f"Uploaded CSV is missing {len(missing_feats)} required model features "
            f"(first few: {', '.join(missing_feats[:5])})."
        )
    else:
        rows_to_send, attack_classes_in_csv = select_batch_rows(
            df=df_input,
            feature_list=selected_feats,
            max_rows=max_rows,
            balanced=use_balanced,
            critical_rule=critical_rule,
        )

        progress = st.progress(0, text="Sending flows to FastAPI...")
        results: list[dict[str, Any]] = []
        scan_error: str | None = None

        for i, (row_num, flow_rec, true_lbl) in enumerate(rows_to_send):
            pred_res, pred_err = post_prediction(
                api_url,
                features=flow_rec,
                source="csv-batch-analyzer",
                log_alert=True,
            )
            if pred_err:
                scan_error = pred_err
                break
            if pred_res:
                conf = float(pred_res.get("confidence", 0.0) or 0.0)
                mal_prob = float(pred_res.get("malicious_probability", 0.0) or 0.0)
                entry: dict[str, Any] = {
                    "Row #": row_num,
                    "Prediction": pred_res.get("prediction", "Normal"),
                    "Detected Class": pred_res.get("detected_class", "BENIGN"),
                    "Confidence": conf,
                    "Malicious Prob": mal_prob,
                    "Risk": str(pred_res.get("risk", "LOW")).upper(),
                    "Latency (ms)": pred_res.get("latency_ms"),
                }
                if true_lbl is not None:
                    entry["True Label"] = true_lbl
                results.append(entry)
            progress.progress(
                (i + 1) / max(1, len(rows_to_send)),
                text=f"Analyzing flow {i + 1}/{len(rows_to_send)}...",
            )

        progress.empty()
        if scan_error:
            st.error(scan_error)
        if results:
            st.session_state["batch_results_df"] = pd.DataFrame(results)
            st.session_state["batch_source_name"] = dataset_name
            st.session_state["batch_available_attacks"] = attack_classes_in_csv

# --- Results Section ---
results_df: pd.DataFrame | None = st.session_state.get("batch_results_df")
if results_df is not None and not results_df.empty:
    available_attacks: list[str] = st.session_state.get("batch_available_attacks", [])
    scanned_name: str = st.session_state.get("batch_source_name", "CSV")

    if len(available_attacks) <= 1 and scanned_name != "sample_traffic.csv":
        found_text = ", ".join(available_attacks) if available_attacks else "none (only BENIGN)"
        st.info(
            f"**Heads up:** `{scanned_name}` only contains attack class(es): **{found_text}**. "
            "Switch to **Use Built-in sample_traffic.csv** above to see multiple attack categories and `CRITICAL` risk tiers."
        )

    st.markdown("---")
    st.subheader("📊 Batch Scan Executive Summary")

    total_flows = len(results_df)
    normal_flows = int((results_df["Prediction"] == "Normal").sum())
    malicious_flows = int((results_df["Prediction"] == "Malicious").sum())
    avg_conf_pct = float(results_df["Confidence"].mean() * 100)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Flows Analyzed", f"{total_flows:,}")
    k2.metric("Normal Traffic (BENIGN)", f"{normal_flows:,}")
    k3.metric("Malicious Threats Detected", f"{malicious_flows:,}")
    k4.metric("Average AI Confidence", f"{avg_conf_pct:.1f}%")

    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("Detected Traffic & Attack Categories")
        class_counts = (
            results_df["Detected Class"]
            .value_counts()
            .rename_axis("Traffic / Attack Class")
            .reset_index(name="Count")
        )
        max_class_count = int(class_counts["Count"].max()) if not class_counts.empty else 0
        fig_cats = px.bar(
            class_counts,
            x="Count",
            y="Traffic / Attack Class",
            orientation="h",
            text="Count",
            color="Traffic / Attack Class",
        )
        fig_cats.update_layout(
            showlegend=False,
            xaxis={"dtick": 1} if max_class_count <= 15 else {},
            yaxis={"categoryorder": "total ascending"},
            margin=dict(t=20, b=20, l=10, r=10),
            height=340,
        )
        st.plotly_chart(fig_cats, width="stretch")

    with col_right:
        st.subheader("Threat Severity Distribution")
        risk_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        risk_counts = (
            results_df["Risk"]
            .value_counts()
            .reindex(risk_order, fill_value=0)
            .rename_axis("Risk Tier")
            .reset_index(name="Count")
        )
        max_risk_count = int(risk_counts["Count"].max()) if not risk_counts.empty else 0
        fig_risk = px.bar(
            risk_counts,
            x="Risk Tier",
            y="Count",
            text="Count",
            color="Risk Tier",
            category_orders={"Risk Tier": risk_order},
            color_discrete_map={
                "LOW": "#22c55e",
                "MEDIUM": "#f59e0b",
                "HIGH": "#f97316",
                "CRITICAL": "#dc2626",
            },
        )
        fig_risk.update_traces(textposition="outside")
        fig_risk.update_layout(
            showlegend=False,
            yaxis={"dtick": 1} if max_risk_count <= 15 else {},
            margin=dict(t=35, b=20, l=10, r=10),
            height=340,
        )
        st.plotly_chart(fig_risk, width="stretch")

    st.markdown("---")
    st.subheader("📋 Row-by-Row Prediction Results")

    filter_col, dl_col = st.columns([2, 1])
    with filter_col:
        table_risk_filter = st.selectbox(
            "Filter Results by Risk Tier",
            options=["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )

    display_df = results_df.copy()
    if table_risk_filter != "ALL":
        display_df = display_df[display_df["Risk"] == table_risk_filter]

    with dl_col:
        st.write("")
        csv_bytes = results_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="⬇️ Download Results CSV",
            data=csv_bytes,
            file_name="batch_scan_results.csv",
            mime="text/csv",
            width="stretch",
        )

    formatted_df = display_df.copy()
    formatted_df["Confidence"] = formatted_df["Confidence"].apply(lambda x: f"{x * 100:.1f}%")
    formatted_df["Malicious Prob"] = formatted_df["Malicious Prob"].apply(lambda x: f"{x * 100:.1f}%")
    st.dataframe(formatted_df, width="stretch", hide_index=True)
else:
    st.info("Select a traffic source above and click **Run Batch Analysis** to scan flows and generate charts.")
