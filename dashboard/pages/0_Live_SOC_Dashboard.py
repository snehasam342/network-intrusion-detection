from datetime import datetime
import math
import os
from pathlib import Path
import random
import re
from typing import Any

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")

DATA_DIR = Path("data")

st.set_page_config(
    page_title="Network Intrusion Detection SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
import sys
from pathlib import Path

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

from auth import require_login

require_login()


def fetch_json(base_url: str, endpoint: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """Perform a GET request against the FastAPI backend."""
    try:
        response = requests.get(f"{base_url.rstrip('/')}{endpoint}", params=params, timeout=10)
        response.raise_for_status()
        return response.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach FastAPI server at {base_url}. Start Uvicorn in Terminal 1 first."
    except requests.exceptions.HTTPError as exc:
        return None, f"API returned HTTP {exc.response.status_code}: {exc.response.text}"
    except Exception as exc:
        return None, f"Request failed: {exc}"


def post_prediction(
    base_url: str,
    features: dict[str, float | int],
    source: str = "streamlit-dashboard",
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


@st.cache_data(show_spinner=False)
def load_flow_pools(
    selected_features: tuple[str, ...],
    benign_cap: int = 80,
    per_class_cap: int = 40,
) -> dict[str, Any]:
    """Cache pools of real benign and per-class attack flows from local CSVs."""
    benign_rows: list[dict[str, float]] = []
    attack_by_class: dict[str, list[dict[str, float]]] = {}

    if not DATA_DIR.exists() or not selected_features:
        return {"benign": benign_rows, "attacks": attack_by_class}

    feature_list = list(selected_features)
    for csv_path in sorted(DATA_DIR.rglob("*.csv")):
        try:
            chunk = pd.read_csv(csv_path, nrows=50_000, low_memory=False)
            chunk.columns = [str(c).strip() for c in chunk.columns]
            if not all(f in chunk.columns for f in feature_list) or "Label" not in chunk.columns:
                continue

            labels = chunk["Label"].astype(str).str.strip()
            feats = (
                chunk[feature_list]
                .apply(pd.to_numeric, errors="coerce")
                .replace([float("inf"), float("-inf")], 0.0)
                .fillna(0.0)
            )

            if len(benign_rows) < benign_cap:
                b_sub = feats[labels == "BENIGN"].head(benign_cap - len(benign_rows))
                benign_rows.extend(_clean_record(r) for r in b_sub.to_dict(orient="records"))

            attack_mask = (labels != "BENIGN") & (labels != "") & (labels.str.lower() != "nan")
            if attack_mask.any():
                for lbl, grp in feats[attack_mask].groupby(labels[attack_mask]):
                    bucket = attack_by_class.setdefault(str(lbl), [])
                    if len(bucket) < per_class_cap:
                        a_sub = grp.head(per_class_cap - len(bucket))
                        bucket.extend(_clean_record(r) for r in a_sub.to_dict(orient="records"))
        except Exception:
            continue

    return {"benign": benign_rows, "attacks": attack_by_class}


def get_session_hotspot_weights(class_names: list[str]) -> dict[str, float]:
    """Pick 2-3 hotspot classes per session so attack bar counts look naturally uneven."""
    cached: dict[str, float] = st.session_state.get("hotspot_weights", {})
    if cached and set(cached.keys()).issubset(set(class_names)):
        return cached

    weight_pattern = [5.0, 3.0, 1.5]
    shuffled = list(class_names)
    random.shuffle(shuffled)
    hotspots = {cls: weight_pattern[i] for i, cls in enumerate(shuffled[:3])}
    st.session_state.hotspot_weights = hotspots
    return hotspots


def get_critical_candidate_classes(class_names: list[str], critical_rule: str = "") -> list[str]:
    """Prioritize attack classes likely to trigger CRITICAL risk using real backend predictions and policy rules."""
    rule_lower = critical_rule.lower()
    observed_critical_classes: set[str] = st.session_state.get("critical_classes", set())

    rule_matches: list[str] = []
    known_critical: list[str] = []
    other_hints: list[str] = []

    for cls in class_names:
        cls_lower = cls.lower()
        if cls in observed_critical_classes:
            rule_matches.append(cls)
        elif rule_lower and len(cls_lower) >= 3 and re.search(rf"\b{re.escape(cls_lower)}\b", rule_lower):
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


def sample_single_flow(pools: dict[str, Any]) -> dict[str, float] | None:
    """Pick one real flow targeting LOW (45%), MEDIUM (25%), HIGH (20%), and rare CRITICAL (10%)."""
    benign_pool: list[dict[str, float]] = pools.get("benign", [])
    attacks_map: dict[str, list[dict[str, float]]] = pools.get("attacks", {})
    class_names = sorted(attacks_map.keys())

    if not benign_pool and not class_names:
        return None

    observed: dict[str, list[dict[str, float]]] = st.session_state.observed_flows_by_risk
    target_tier = random.choices(
        ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        weights=[45, 25, 20, 10],
        k=1,
    )[0]

    # Reuse a real flow previously scored at the chosen tier by FastAPI
    if observed.get(target_tier):
        return random.choice(observed[target_tier])

    # Before all tiers are seen, sample benign for LOW and cycle across all attack classes otherwise
    if target_tier == "LOW" and benign_pool:
        return random.choice(benign_pool)

    if class_names:
        idx = st.session_state.single_attack_idx % len(class_names)
        st.session_state.single_attack_idx += 1
        return random.choice(attacks_map[class_names[idx]])

    return random.choice(benign_pool)


def sample_batch_flows(
    pools: dict[str, Any],
    batch_size: int,
    critical_rule: str = "",
) -> list[dict[str, float]]:
    """Build a shuffled batch maximizing attack category variety with uneven bar counts and realistic CRITICAL presence."""
    benign_pool: list[dict[str, float]] = pools.get("benign", [])
    attacks_map: dict[str, list[dict[str, float]]] = pools.get("attacks", {})
    class_names = sorted(attacks_map.keys())

    if not benign_pool and not class_names:
        return []

    if benign_pool and class_names:
        normal_ratio = random.uniform(0.30, 0.36)
        normal_count = max(1, min(batch_size - 1, round(batch_size * normal_ratio)))
        attack_count = batch_size - normal_count
    elif benign_pool:
        normal_count, attack_count = batch_size, 0
    else:
        normal_count, attack_count = 0, batch_size

    flows: list[dict[str, float]] = []

    if attack_count > 0 and class_names:
        observed_critical: list[dict[str, float]] = st.session_state.observed_flows_by_risk.get("CRITICAL", [])
        remaining_attack = attack_count

        # Once a real CRITICAL flow has been seen, include 1 so CRITICAL stays present and small
        if observed_critical and remaining_attack >= 2:
            flows.append(random.choice(observed_critical))
            remaining_attack -= 1

        if remaining_attack >= 5:
            min_extra = max(2, round(remaining_attack * 0.35))
        elif remaining_attack >= 3:
            min_extra = 1
        else:
            min_extra = 0

        # Prioritize unseen classes (and likely CRITICAL classes until seen once)
        seen: set[str] = st.session_state.seen_classes
        forced_critical = (
            []
            if observed_critical
            else get_critical_candidate_classes(class_names, critical_rule)[:3]
        )

        unseen_classes = [c for c in class_names if c not in seen and c not in forced_critical]
        seen_list = [c for c in class_names if c in seen and c not in forced_critical]
        random.shuffle(unseen_classes)
        random.shuffle(seen_list)
        prioritized = forced_critical + unseen_classes + seen_list

        distinct_count = min(len(class_names), remaining_attack - min_extra)
        extra_slots = remaining_attack - distinct_count

        chosen_distinct = prioritized[:distinct_count]
        for cls in chosen_distinct:
            flows.append(random.choice(attacks_map[cls]))

        # Spend remaining slots unevenly on hotspot classes (avoid piling extra onto CRITICAL)
        if extra_slots > 0:
            hotspot_weights = get_session_hotspot_weights(class_names)
            class_last_risk: dict[str, str] = st.session_state.class_last_risk

            candidates = [
                c
                for c in chosen_distinct
                if c in hotspot_weights and class_last_risk.get(c) != "CRITICAL"
            ]
            if not candidates:
                candidates = [c for c in chosen_distinct if class_last_risk.get(c) != "CRITICAL"]
            if not candidates:
                candidates = list(chosen_distinct)

            weights = [hotspot_weights.get(c, 1.0) for c in candidates]
            for cls in random.choices(candidates, weights=weights, k=extra_slots):
                flows.append(random.choice(attacks_map[cls]))

    if normal_count > 0:
        flows.extend(random.choices(benign_pool, k=normal_count))

    random.shuffle(flows)
    return flows


def init_session_state() -> None:
    if "traffic_events" not in st.session_state:
        st.session_state.traffic_events = []
    if "seeded_from_alerts" not in st.session_state:
        st.session_state.seeded_from_alerts = False
    if "batch_cursor" not in st.session_state:
        st.session_state.batch_cursor = 0
    if "hotspot_weights" not in st.session_state:
        st.session_state.hotspot_weights = {}
    if "observed_flows_by_risk" not in st.session_state:
        st.session_state.observed_flows_by_risk = {
            "LOW": [],
            "MEDIUM": [],
            "HIGH": [],
            "CRITICAL": [],
        }
    if "class_last_risk" not in st.session_state:
        st.session_state.class_last_risk = {}
    if "seen_classes" not in st.session_state:
        st.session_state.seen_classes = set()
    if "critical_classes" not in st.session_state:
        st.session_state.critical_classes = set()
    if "single_attack_idx" not in st.session_state:
        st.session_state.single_attack_idx = 0


def seed_initial_events_from_alerts(alerts: list[dict[str, Any]]) -> None:
    """Populate initial dashboard state from historical API alerts so charts render immediately."""
    if st.session_state.seeded_from_alerts or not alerts:
        return
    seeded: list[dict[str, Any]] = []
    for item in reversed(alerts):
        conf = item.get("confidence")
        seeded.append(
            {
                "timestamp": item.get("timestamp", datetime.utcnow().isoformat()),
                "prediction": item.get("prediction", "Malicious"),
                "detected_class": item.get("detected_class", "Unknown"),
                "confidence": float(conf) if conf is not None else 0.85,
                "malicious_probability": float(conf) if conf is not None else 0.85,
                "risk": item.get("risk", "HIGH"),
                "latency_ms": None,
                "source": item.get("source", "historical-log"),
            }
        )
    st.session_state.traffic_events = seeded
    st.session_state.seeded_from_alerts = True


def record_prediction_event(
    result: dict[str, Any],
    source: str,
    flow: dict[str, float] | None = None,
) -> None:
    conf = result.get("confidence")
    mal_prob = result.get("malicious_probability")
    prediction = result.get("prediction", "Normal")
    detected_class = result.get("detected_class", "BENIGN")
    risk = str(result.get("risk", "LOW")).upper()

    st.session_state.traffic_events.append(
        {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "prediction": prediction,
            "detected_class": detected_class,
            "confidence": float(conf) if conf is not None else 0.0,
            "malicious_probability": float(mal_prob) if mal_prob is not None else 0.0,
            "risk": risk,
            "latency_ms": result.get("latency_ms"),
            "source": source,
        }
    )

    if flow is not None and risk in st.session_state.observed_flows_by_risk:
        bucket = st.session_state.observed_flows_by_risk[risk]
        if len(bucket) < 25:
            bucket.append(flow)

    if prediction == "Malicious" and detected_class:
        st.session_state.seen_classes.add(str(detected_class))
        st.session_state.class_last_risk[str(detected_class)] = risk
        if risk == "CRITICAL":
            st.session_state.critical_classes.add(str(detected_class))


init_session_state()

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

st.sidebar.markdown("---")
st.sidebar.subheader("Live Traffic Simulation (via API)")
st.sidebar.caption("Sends network flow payloads to FastAPI POST /predict in real time.")

if st.sidebar.button("🔍 Inspect 1 Sample Flow", width="stretch", disabled=bool(health_err)):
    selected_feats = tuple(model_info.get("selected_features", [])) if model_info else ()
    flow_pools = load_flow_pools(selected_feats)
    chosen_flow = sample_single_flow(flow_pools)

    sample_err = None
    if chosen_flow is None:
        sample_payload, sample_err = fetch_json(api_url, "/sample-request")
        if sample_payload and "features" in sample_payload:
            chosen_flow = sample_payload["features"]

    if sample_err:
        st.sidebar.error(sample_err)
    elif chosen_flow is not None:
        pred_res, pred_err = post_prediction(
            api_url,
            features=chosen_flow,
            source="dashboard-single-inspect",
            log_alert=True,
        )
        if pred_err:
            st.sidebar.error(pred_err)
        elif pred_res:
            record_prediction_event(pred_res, "dashboard-single-inspect", flow=chosen_flow)
            st.sidebar.info(
                f"Result: **{pred_res['prediction']}** ({pred_res['detected_class']}) • Risk: **{pred_res['risk']}**"
            )

batch_size = st.sidebar.slider("Batch Stream Size (Flows)", min_value=5, max_value=40, value=20, step=5)
if st.sidebar.button("⚡ Stream Traffic Batch", width="stretch", disabled=bool(health_err)):
    selected_feats = tuple(model_info.get("selected_features", [])) if model_info else ()
    risk_policy = model_info.get("risk_policy") if (model_info and isinstance(model_info.get("risk_policy"), dict)) else {}
    critical_rule = str(risk_policy.get("CRITICAL", ""))

    flow_pools = load_flow_pools(selected_feats)
    sensor_flows = sample_batch_flows(flow_pools, batch_size, critical_rule=critical_rule)

    if not sensor_flows:
        sample_payload, _ = fetch_json(api_url, "/sample-request")
        if sample_payload and "features" in sample_payload:
            sensor_flows = [sample_payload["features"]] * batch_size

    if sensor_flows:
        progress = st.sidebar.progress(0, text="Sending flows to FastAPI...")
        sent = 0
        for idx, flow in enumerate(sensor_flows):
            pred_res, pred_err = post_prediction(
                api_url,
                features=flow,
                source="dashboard-stream-sensor",
                log_alert=True,
            )
            if pred_err:
                st.sidebar.error(pred_err)
                break
            if pred_res:
                record_prediction_event(pred_res, "dashboard-stream-sensor", flow=flow)
                sent += 1
            progress.progress(
                (idx + 1) / len(sensor_flows),
                text=f"Sending flow {idx + 1}/{len(sensor_flows)} to FastAPI...",
            )
        st.session_state.batch_cursor += sent
        progress.empty()
        st.sidebar.success(f"Analyzed {sent} flows via POST /predict")

st.sidebar.markdown("---")
st.sidebar.subheader("Alert Log Filters")
risk_filter = st.sidebar.selectbox("Filter Recent Alerts by Risk", options=["ALL", "CRITICAL", "HIGH", "MEDIUM"])
alert_limit = st.sidebar.slider("Max Alerts to Display", min_value=5, max_value=100, value=20, step=5)

if st.sidebar.button("🔄 Refresh Dashboard", width="stretch"):
    st.rerun()

# --- Main Header ---
st.title("NETWORK INTRUSION DETECTION")
st.caption("Real-Time Security Operations Dashboard • Connected to FastAPI Inference & Alert Engine")

if health_err:
    st.error(
        f"**Backend Connection Error:** {health_err}\n\n"
        "Open Terminal 1 in VS Code and run: `uvicorn src.api.main:app --reload`"
    )
    st.stop()

# Fetch live alerts from API
alert_params: dict[str, Any] = {"limit": alert_limit}
if risk_filter != "ALL":
    alert_params["risk"] = risk_filter
alerts_payload, alerts_err = fetch_json(api_url, "/alerts", params=alert_params)
all_alerts_payload, _ = fetch_json(api_url, "/alerts", params={"limit": 200})

alerts_list = alerts_payload.get("alerts", []) if alerts_payload else []
total_logged_alerts = all_alerts_payload.get("total_matching_alerts", len(alerts_list)) if all_alerts_payload else 0

# Disabled so the dashboard starts cleanly at 0 instead of 100% old malicious alerts
# seed_initial_events_from_alerts(all_alerts_payload.get("alerts", []) if all_alerts_payload else [])

events_df = pd.DataFrame(st.session_state.traffic_events)

# --- Top Summary KPI Row ---
total_traffic = len(events_df)
normal_traffic = int((events_df["prediction"] == "Normal").sum()) if not events_df.empty else 0
malicious_traffic = int((events_df["prediction"] == "Malicious").sum()) if not events_df.empty else 0

kpi1, kpi2, kpi3, kpi4 = st.columns(4)
kpi1.metric("Total Traffic Analyzed", f"{total_traffic:,}")
kpi2.metric("Normal Traffic (BENIGN)", f"{normal_traffic:,}")
kpi3.metric("Malicious Traffic Detected", f"{malicious_traffic:,}")
kpi4.metric("Active Logged Alerts", f"{total_logged_alerts:,}")

st.markdown("---")

# --- Row 1: Traffic Classification & Traffic Activity ---
col_left, col_right = st.columns(2)

with col_left:
    st.subheader("Traffic Classification (Normal vs. Malicious)")
    if events_df.empty:
        st.info("No traffic analyzed yet. Click **Stream Traffic Batch** in the sidebar to begin.")
    else:
        class_counts = (
            events_df["prediction"]
            .value_counts()
            .rename_axis("Traffic Type")
            .reset_index(name="Flows")
        )
        fig_donut = px.pie(
            class_counts,
            names="Traffic Type",
            values="Flows",
            hole=0.52,
            color="Traffic Type",
            color_discrete_map={"Normal": "#22c55e", "Malicious": "#ef4444"},
        )
        fig_donut.update_traces(textposition="inside", textinfo="percent+label+value")
        fig_donut.update_layout(margin=dict(t=20, b=20, l=10, r=10), height=320)
        st.plotly_chart(fig_donut, width="stretch")

with col_right:
    st.subheader("Traffic Activity & Threat Probability")
    if events_df.empty:
        st.info("Waiting for incoming traffic stream...")
    else:
        activity_df = events_df.reset_index().rename(columns={"index": "Flow #"})
        activity_df["Flow #"] = activity_df["Flow #"] + 1
        fig_activity = px.area(
            activity_df,
            x="Flow #",
            y="malicious_probability",
            color="prediction",
            markers=True,
            labels={"malicious_probability": "Malicious Probability", "Flow #": "Analyzed Flow Sequence"},
            color_discrete_map={"Normal": "#22c55e", "Malicious": "#ef4444"},
        )
        fig_activity.update_yaxes(range=[0, 1.05])
        fig_activity.update_layout(margin=dict(t=20, b=20, l=10, r=10), height=320)
        st.plotly_chart(fig_activity, width="stretch")

st.markdown("---")

# --- Row 2: Attack Distribution & Risk Level / Confidence ---
col_atk, col_risk = st.columns(2)

with col_atk:
    st.subheader("Attack Categories Distribution")
    malicious_df = events_df[events_df["prediction"] == "Malicious"] if not events_df.empty else pd.DataFrame()
    if malicious_df.empty:
        st.info("No malicious attack categories recorded yet. Stream a traffic batch from the sidebar.")
    else:
        attack_counts = (
            malicious_df["detected_class"]
            .value_counts()
            .rename_axis("Attack Category")
            .reset_index(name="Count")
        )
        fig_attack = px.bar(
            attack_counts,
            x="Count",
            y="Attack Category",
            orientation="h",
            text="Count",
            color="Attack Category",
        )
        fig_attack.update_layout(
            showlegend=False,
            xaxis={"dtick": 1},
            yaxis={"categoryorder": "total ascending"},
            margin=dict(t=20, b=20, l=10, r=10),
            height=320,
        )
        st.plotly_chart(fig_attack, width="stretch")

with col_risk:
    st.subheader("Risk Level & Model Confidence")
    if events_df.empty:
        st.info("No risk telemetry available yet.")
    else:
        risk_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        risk_summary = (
            events_df.groupby("risk", as_index=False)
            .agg(Flows=("prediction", "count"), Avg_Confidence=("confidence", "mean"))
        )
        risk_summary["Avg_Confidence"] = (risk_summary["Avg_Confidence"] * 100).round(1)
        fig_risk = px.bar(
            risk_summary,
            x="risk",
            y="Flows",
            text="Avg_Confidence",
            color="risk",
            category_orders={"risk": risk_order},
            labels={"risk": "Risk Tier", "Flows": "Flow Count"},
            color_discrete_map={
                "LOW": "#22c55e",
                "MEDIUM": "#f59e0b",
                "HIGH": "#f97316",
                "CRITICAL": "#dc2626",
            },
        )
        fig_risk.update_traces(texttemplate="%{y} flows<br>(%{text}% conf)", textposition="outside")
        fig_risk.update_layout(showlegend=False, margin=dict(t=30, b=20, l=10, r=10), height=320)
        st.plotly_chart(fig_risk, width="stretch")

st.markdown("---")

# --- Row 3: Recent Alerts Table ---
st.subheader("Recent Intrusion Alerts")
if alerts_err:
    st.warning(alerts_err)
elif not alerts_list:
    st.info("No alerts match the current risk filter.")
else:
    alerts_df = pd.DataFrame(alerts_list)
    display_cols = [
        c
        for c in [
            "timestamp",
            "alert_id",
            "risk",
            "detected_class",
            "confidence",
            "destination_port",
            "source",
            "message",
        ]
        if c in alerts_df.columns
    ]
    formatted_alerts = alerts_df[display_cols].copy()
    if "confidence" in formatted_alerts.columns:
        formatted_alerts["confidence"] = formatted_alerts["confidence"].apply(
            lambda x: f"{float(x) * 100:.1f}%" if pd.notna(x) else "N/A"
        )
    st.dataframe(formatted_alerts, width="stretch", hide_index=True)

st.markdown("---")

# --- Row 4: Model Performance & Governance ---
st.subheader("Model Performance & Risk Policy")
if model_err or not model_info:
    st.warning(model_err or "Model metadata unavailable.")
else:
    metrics = model_info.get("evaluation_metrics", {})
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Model", "Tuned Random Forest")
    m2.metric("Test Accuracy", f"{metrics.get('accuracy', 0) * 100:.2f}%")
    m3.metric("Weighted F1", f"{metrics.get('weighted_f1', 0) * 100:.2f}%")
    m4.metric("Attack Precision", f"{metrics.get('binary_attack_precision', 0) * 100:.2f}%")
    m5.metric("Attack Recall", f"{metrics.get('binary_attack_recall', 0) * 100:.2f}%")

    with st.expander("View Risk Escalation Rules & Supported Attack Classes"):
        left_meta, right_meta = st.columns(2)
        with left_meta:
            st.markdown("**Risk Policy Thresholds**")
            policy_df = pd.DataFrame(
                [{"Risk Level": k, "Trigger Condition": v} for k, v in model_info.get("risk_policy", {}).items()]
            )
            st.table(policy_df)
        with right_meta:
            st.markdown(f"**Supported Traffic Classes ({len(model_info.get('supported_classes', []))})**")
            st.write(", ".join(model_info.get("supported_classes", [])))
            st.caption(f"Evaluated on {metrics.get('test_samples', 0):,} held-out CIC-IDS2017 test flows.")
