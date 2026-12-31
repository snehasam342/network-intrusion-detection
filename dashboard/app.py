from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pandas as pd
import requests
import streamlit as st

from auth import require_login

st.set_page_config(
    page_title="SOC Command Hub | Network IDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Pass show_home_button=False because this IS the main menu hub
require_login(show_home_button=False)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BLOCKLIST_FILE = PROJECT_ROOT / "configs" / "blocked_ips.json"
LOGS_DIR = PROJECT_ROOT / "logs"
DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")


def fetch_json(
    base_url: str, endpoint: str, params: dict[str, Any] | None = None
) -> tuple[Any, str | None]:
    """Perform a GET request against the FastAPI backend."""
    try:
        response = requests.get(
            f"{base_url.rstrip('/')}{endpoint}", params=params, timeout=5
        )
        response.raise_for_status()
        return response.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Offline ({base_url})"
    except Exception as exc:
        return None, str(exc)


def count_blocked_ips() -> int:
    """Count active firewall rules stored in configs/blocked_ips.json."""
    if not BLOCKLIST_FILE.exists():
        return 0
    try:
        data = json.loads(BLOCKLIST_FILE.read_text(encoding="utf-8"))
        return len(data) if isinstance(data, dict) else 0
    except Exception:
        return 0


def count_logged_alerts(api_base_url: str) -> int:
    """Count logged alerts from FastAPI /alerts with fallback to local JSONL files."""
    for params in (None, {"limit": 100}):
        payload, err = fetch_json(api_base_url, "/alerts", params=params)
        if err or payload is None:
            continue
        if isinstance(payload, list):
            return len(payload)
        if isinstance(payload, dict):
            for key in ("alerts", "recent_alerts", "items", "data", "results"):
                if isinstance(payload.get(key), list):
                    return len(payload[key])

    total = 0
    if LOGS_DIR.exists():
        for log_file in LOGS_DIR.rglob("*.jsonl"):
            try:
                total += sum(
                    1
                    for line in log_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
            except Exception:
                continue
    return total


# --- Sidebar Control Panel ---
with st.sidebar:
    st.header("🛡️ SOC Control Panel")
    api_base_url = st.text_input("FastAPI Backend URL", value=DEFAULT_API_URL)
    health_data, health_err = fetch_json(api_base_url, "/health")
    api_healthy = isinstance(health_data, dict) and health_data.get("status") == "healthy"
    feature_count = health_data.get("expected_feature_count", 69) if api_healthy else 69

    if api_healthy:
        st.success(f"API Healthy • {feature_count} Features Loaded")
    else:
        st.error(health_err or "FastAPI backend offline.")

# --- Hub Header Styling ---
status_label = "ENGINE ONLINE" if api_healthy else "ENGINE OFFLINE"
status_class = "online" if api_healthy else "offline"

st.markdown(
    f"""
<style>
.hub-hero {{
    position: relative;
    overflow: hidden;
    padding: 1.75rem 2.1rem;
    border-radius: 16px;
    background: linear-gradient(135deg, rgba(0, 243, 255, 0.14) 0%, rgba(11, 17, 38, 0.92) 52%, rgba(255, 0, 127, 0.16) 100%);
    border: 1px solid rgba(0, 243, 255, 0.35);
    box-shadow: 0 0 36px rgba(0, 243, 255, 0.12), inset 0 0 24px rgba(255, 0, 127, 0.06);
    margin-bottom: 1.6rem;
}}
.hub-hero-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-bottom: 0.55rem;
}}
.hub-kicker {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.74rem;
    letter-spacing: 0.1em;
    color: #00f3ff;
    text-transform: uppercase;
}}
.hub-status-pill {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    font-weight: 700;
    padding: 0.25rem 0.75rem;
    border-radius: 999px;
    letter-spacing: 0.06em;
}}
.hub-status-pill.online {{
    color: #00ff9d;
    background: rgba(0, 255, 157, 0.10);
    border: 1px solid rgba(0, 255, 157, 0.45);
    box-shadow: 0 0 12px rgba(0, 255, 157, 0.2);
}}
.hub-status-pill.offline {{
    color: #ff4d6d;
    background: rgba(255, 77, 109, 0.10);
    border: 1px solid rgba(255, 77, 109, 0.45);
}}
.hub-hero h1 {{
    margin: 0;
    font-size: 2.05rem;
    letter-spacing: 0.04em;
}}
.hub-hero p {{
    margin: 0.45rem 0 0 0;
    color: #b8d0ee;
    font-size: 1.04rem;
}}
.module-badge {{
    display: inline-block;
    padding: 0.22rem 0.72rem;
    border-radius: 999px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.70rem;
    font-weight: 700;
    letter-spacing: 0.07em;
    text-transform: uppercase;
    margin-bottom: 0.55rem;
    color: #00f3ff;
    background: rgba(0, 243, 255, 0.10);
    border: 1px solid rgba(0, 243, 255, 0.35);
}}
.module-badge.magenta {{
    color: #ff4da6;
    background: rgba(255, 0, 127, 0.10);
    border: 1px solid rgba(255, 0, 127, 0.35);
}}
</style>
<div class="hub-hero">
    <div class="hub-hero-top">
        <span class="hub-kicker">// CYBERSHIELD COMMAND HUB • 69-FEATURE ML ENGINE</span>
        <span class="hub-status-pill {status_class}">● {status_label}</span>
    </div>
    <h1>🛡️ Network Intrusion Detection — Command Hub</h1>
    <p>Select a Security Operations module below to inspect live traffic, scan CSV telemetry, simulate attacks, or manage firewall rules.</p>
</div>
    """,
    unsafe_allow_html=True,
)

# --- Quick System Status Metrics ---
alert_count = count_logged_alerts(api_base_url)
blocked_count = count_blocked_ips()

s1, s2, s3, s4 = st.columns(4)
s1.metric("Detection Engine", "Online" if api_healthy else "Offline")
s2.metric("Model Accuracy", "99.82%")
s3.metric("Logged Intrusion Alerts", f"{alert_count}")
s4.metric("Active Firewall Blocks", f"{blocked_count}")

st.divider()
st.subheader("🧭 Select an Interface to Launch")

# --- Row 1: Cards 1 & 2 ---
row1_col1, row1_col2 = st.columns(2, gap="large")

with row1_col1:
    with st.container(border=True):
        st.markdown('<span class="module-badge">Module 1 • Live Monitoring</span>', unsafe_allow_html=True)
        st.markdown("### 📊 Real-Time SOC Monitor")
        st.write(
            "Inspect live network flow classifications, normal vs. malicious ratios, threat probability timelines, and active risk tiers connected directly to your FastAPI inference engine."
        )
        st.caption("Best for: Real-time monitoring & overview KPIs")
        if st.button("Open Real-Time SOC Monitor →", key="btn_soc", type="primary", use_container_width=True):
            st.switch_page("pages/0_Live_SOC_Dashboard.py")

with row1_col2:
    with st.container(border=True):
        st.markdown('<span class="module-badge magenta">Module 2 • Batch Scanning</span>', unsafe_allow_html=True)
        st.markdown("### 📂 CSV Batch Analyzer")
        st.write(
            "Generate calibrated 69-feature test datasets or upload recorded network flow `.csv` files to batch-score rows, visualize severity charts, and download scored reports."
        )
        st.caption("Best for: Offline telemetry audits & CSV predictions")
        if st.button("Open CSV Batch Analyzer →", key="btn_csv", type="primary", use_container_width=True):
            st.switch_page("pages/1_CSV_Batch_Analyzer.py")

st.write("")

# --- Row 2: Cards 3 & 4 ---
row2_col1, row2_col2 = st.columns(2, gap="large")

with row2_col1:
    with st.container(border=True):
        st.markdown('<span class="module-badge">Module 3 • Attack Simulation</span>', unsafe_allow_html=True)
        st.markdown("### ⚡ Live Attack Simulator")
        st.write(
            "Safely launch simulated PortScan, DDoS, FTP-Patator, and Botnet campaigns, watch the live packet inspection console flag threats, and block attacker IPs in one click."
        )
        st.caption("Best for: Safe live attack demos & testing detections")
        if st.button("Open Live Attack Simulator →", key="btn_sim", type="primary", use_container_width=True):
            st.switch_page("pages/2_Live_Attack_Simulator.py")

with row2_col2:
    with st.container(border=True):
        st.markdown('<span class="module-badge magenta">Module 4 • Response & Reports</span>', unsafe_allow_html=True)
        st.markdown("### 🛡️ Threat Reports & Firewall")
        st.write(
            "Filter historical security alerts by risk tier and attack category, export compliance CSV reports, and block or unblock malicious IPv4 addresses in the perimeter firewall."
        )
        st.caption("Best for: Incident logs, exports & IP blocking rules")
        if st.button("Open Threat Reports & Firewall →", key="btn_fw", type="primary", use_container_width=True):
            st.switch_page("pages/3_Threat_Reports_and_Firewall.py")
