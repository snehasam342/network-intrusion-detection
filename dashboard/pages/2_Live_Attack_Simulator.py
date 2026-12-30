from __future__ import annotations

import json
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import requests
import streamlit as st

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = DASHBOARD_DIR.parent
BLOCKLIST_FILE = PROJECT_ROOT / "configs" / "blocked_ips.json"

if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

from auth import require_login

st.set_page_config(
    page_title="Live Attack Simulator | Network IDS",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded",
)

require_login()

DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")

ATTACK_SCENARIOS: dict[str, dict[str, Any]] = {
    "Nmap SYN Port Scan (Reconnaissance)": {
        "profile": "PortScan",
        "default_src_ip": "185.220.101.42",
        "default_dst_ip": "10.0.0.15",
        "ports": [21, 22, 23, 25, 80, 139, 443, 445, 3389, 8080],
        "description": "Rapid TCP probe packets sweeping across open service ports to map vulnerabilities.",
    },
    "HTTP LOIC DDoS Flood (Denial of Service)": {
        "profile": "DDoS",
        "default_src_ip": "198.51.100.77",
        "default_dst_ip": "10.0.0.15",
        "ports": [80],
        "description": "High-volume HTTP GET flood exhausting web server bandwidth and connection pools.",
    },
    "FTP-Patator Brute-Force (Credential Attack)": {
        "profile": "FTP-Patator",
        "default_src_ip": "203.0.113.91",
        "default_dst_ip": "10.0.0.15",
        "ports": [21],
        "description": "Automated dictionary login attempts hammering FTP port 21.",
    },
    "ARES Botnet C2 Callback (Malware Beacon)": {
        "profile": "Bot",
        "default_src_ip": "91.214.124.88",
        "default_dst_ip": "10.0.0.15",
        "ports": [8080],
        "description": "Compromised host sending covert command-and-control heartbeats on port 8080.",
    },
    "Normal Corporate Traffic (BENIGN Baseline)": {
        "profile": "BENIGN",
        "default_src_ip": "10.0.0.24",
        "default_dst_ip": "10.0.0.15",
        "ports": [53, 443],
        "description": "Legitimate encrypted HTTPS web sessions and internal DNS queries.",
    },
}


def load_blocked_ips() -> dict[str, dict[str, Any]]:
    """Load blocked IP rules from configs/blocked_ips.json."""
    if not BLOCKLIST_FILE.exists():
        return {}
    try:
        data = json.loads(BLOCKLIST_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_blocked_ip(ip_addr: str, reason: str, attack_type: str) -> None:
    """Persist a malicious IP rule to configs/blocked_ips.json."""
    BLOCKLIST_FILE.parent.mkdir(parents=True, exist_ok=True)
    rules = load_blocked_ips()
    rules[ip_addr.strip()] = {
        "ip": ip_addr.strip(),
        "reason": reason,
        "attack_type": attack_type,
        "blocked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "status": "ACTIVE",
    }
    BLOCKLIST_FILE.write_text(json.dumps(rules, indent=2), encoding="utf-8")


def fetch_json(base_url: str, endpoint: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        resp = requests.get(f"{base_url.rstrip('/')}{endpoint}", timeout=10)
        resp.raise_for_status()
        return resp.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach FastAPI server at {base_url}. Start Uvicorn first."
    except Exception as exc:
        return None, str(exc)


def post_json(base_url: str, endpoint: str, payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    try:
        resp = requests.post(f"{base_url.rstrip('/')}{endpoint}", json=payload, timeout=15)
        resp.raise_for_status()
        return resp.json(), None
    except Exception as exc:
        return None, str(exc)


def _set_col(row: dict[str, float], lookup: dict[str, str], name: str, value: float) -> None:
    exact_key = lookup.get(name.strip().lower())
    if exact_key is not None:
        row[exact_key] = float(value)


def synthesize_packet_flow(
    feature_names: list[str], profile: str, dst_port: int, rng: random.Random
) -> dict[str, float]:
    """Generate a 69-feature CIC-IDS2017 flow matching the selected attack or benign profile."""
    row: dict[str, float] = {col: 0.0 for col in feature_names}
    lookup = {col.strip().lower(): col for col in feature_names}

    if profile == "BENIGN":
        if dst_port == 53:
            dur = rng.randint(300, 32000)
            _set_col(row, lookup, "Destination Port", 53)
            _set_col(row, lookup, "Flow Duration", dur)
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
            _set_col(row, lookup, "Flow Bytes/s", round((256 * 1e6) / max(dur, 1), 2))
            _set_col(row, lookup, "Flow Packets/s", round((4 * 1e6) / max(dur, 1), 2))
            _set_col(row, lookup, "Fwd Header Length", 40)
            _set_col(row, lookup, "Bwd Header Length", 40)
            _set_col(row, lookup, "min_seg_size_forward", 20)
            _set_col(row, lookup, "Init_Win_bytes_forward", -1)
            _set_col(row, lookup, "Init_Win_bytes_backward", -1)
            _set_col(row, lookup, "Down/Up Ratio", 1)
        else:
            dur = rng.randint(250000, 2600000)
            _set_col(row, lookup, "Destination Port", 443)
            _set_col(row, lookup, "Flow Duration", dur)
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
            _set_col(row, lookup, "Flow Bytes/s", round((6600 * 1e6) / max(dur, 1), 2))
            _set_col(row, lookup, "Flow Packets/s", round((22 * 1e6) / max(dur, 1), 2))
            _set_col(row, lookup, "Fwd Header Length", 212)
            _set_col(row, lookup, "Bwd Header Length", 252)
            _set_col(row, lookup, "min_seg_size_forward", 20)
            _set_col(row, lookup, "PSH Flag Count", 1)
            _set_col(row, lookup, "Init_Win_bytes_forward", 8192)
            _set_col(row, lookup, "Init_Win_bytes_backward", 65535)
            _set_col(row, lookup, "act_data_pkt_fwd", 4)
            _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "PortScan":
        dur = rng.randint(25, 95)
        _set_col(row, lookup, "Destination Port", dst_port)
        _set_col(row, lookup, "Flow Duration", dur)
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
        _set_col(row, lookup, "Flow Bytes/s", round((8 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow Packets/s", round((2 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow IAT Mean", float(dur))
        _set_col(row, lookup, "Flow IAT Max", float(dur))
        _set_col(row, lookup, "Fwd Header Length", 24)
        _set_col(row, lookup, "Bwd Header Length", 20)
        _set_col(row, lookup, "min_seg_size_forward", 24)
        _set_col(row, lookup, "PSH Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 1024)
        _set_col(row, lookup, "Init_Win_bytes_backward", 0)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "DDoS":
        dur = rng.randint(1800000, 7500000)
        _set_col(row, lookup, "Destination Port", 80)
        _set_col(row, lookup, "Flow Duration", dur)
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
        _set_col(row, lookup, "Flow Bytes/s", round((11625 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow Packets/s", round((9 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow IAT Mean", round(dur / 8, 2))
        _set_col(row, lookup, "Fwd IAT Total", dur)
        _set_col(row, lookup, "Fwd Header Length", 80)
        _set_col(row, lookup, "Bwd Header Length", 112)
        _set_col(row, lookup, "min_seg_size_forward", 20)
        _set_col(row, lookup, "ACK Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 256)
        _set_col(row, lookup, "Init_Win_bytes_backward", 229)
        _set_col(row, lookup, "act_data_pkt_fwd", 3)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "FTP-Patator":
        dur = rng.randint(5500000, 9200000)
        _set_col(row, lookup, "Destination Port", 21)
        _set_col(row, lookup, "Flow Duration", dur)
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
        _set_col(row, lookup, "Flow Bytes/s", round((294 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow Packets/s", round((22 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow IAT Mean", round(dur / 21, 2))
        _set_col(row, lookup, "Fwd IAT Total", dur)
        _set_col(row, lookup, "Fwd Header Length", 296)
        _set_col(row, lookup, "Bwd Header Length", 424)
        _set_col(row, lookup, "min_seg_size_forward", 32)
        _set_col(row, lookup, "PSH Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 29200)
        _set_col(row, lookup, "Init_Win_bytes_backward", 227)
        _set_col(row, lookup, "act_data_pkt_fwd", 6)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    elif profile == "Bot":
        dur = rng.randint(50000, 140000)
        _set_col(row, lookup, "Destination Port", 8080)
        _set_col(row, lookup, "Flow Duration", dur)
        _set_col(row, lookup, "Total Fwd Packets", 3)
        _set_col(row, lookup, "Total Backward Packets", 3)
        _set_col(row, lookup, "Total Length of Fwd Packets", 208)
        _set_col(row, lookup, "Total Length of Bwd Packets", 134)
        _set_col(row, lookup, "Fwd Packet Length Max", 208)
        _set_col(row, lookup, "Fwd Packet Length Mean", 69.33)
        _set_col(row, lookup, "Fwd Packet Length Std", 120.09)
        _set_col(row, lookup, "Bwd Packet Length Max", 134)
        _set_col(row, lookup, "Bwd Packet Length Mean", 44.67)
        _set_col(row, lookup, "Bwd Packet Length Std", 77.36)
        _set_col(row, lookup, "Max Packet Length", 208)
        _set_col(row, lookup, "Packet Length Mean", 48.86)
        _set_col(row, lookup, "Packet Length Std", 85.15)
        _set_col(row, lookup, "Packet Length Variance", 7250.5)
        _set_col(row, lookup, "Average Packet Size", 57.0)
        _set_col(row, lookup, "Avg Fwd Segment Size", 69.33)
        _set_col(row, lookup, "Avg Bwd Segment Size", 44.67)
        _set_col(row, lookup, "Subflow Fwd Packets", 3)
        _set_col(row, lookup, "Subflow Fwd Bytes", 208)
        _set_col(row, lookup, "Subflow Bwd Packets", 3)
        _set_col(row, lookup, "Subflow Bwd Bytes", 134)
        _set_col(row, lookup, "Flow Bytes/s", round((342 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow Packets/s", round((6 * 1e6) / max(dur, 1), 2))
        _set_col(row, lookup, "Flow IAT Mean", round(dur / 5, 2))
        _set_col(row, lookup, "Fwd IAT Total", dur)
        _set_col(row, lookup, "Fwd Header Length", 72)
        _set_col(row, lookup, "Bwd Header Length", 72)
        _set_col(row, lookup, "min_seg_size_forward", 20)
        _set_col(row, lookup, "PSH Flag Count", 1)
        _set_col(row, lookup, "Init_Win_bytes_forward", 8192)
        _set_col(row, lookup, "Init_Win_bytes_backward", 219)
        _set_col(row, lookup, "act_data_pkt_fwd", 1)
        _set_col(row, lookup, "Down/Up Ratio", 1)

    return row


# --- Sidebar ---
with st.sidebar:
    st.header("🛡️ SOC Control Panel")
    api_base_url = st.text_input("FastAPI Backend URL", value=DEFAULT_API_URL)
    health_data, health_err = fetch_json(api_base_url, "/health")
    if health_data and health_data.get("status") == "healthy":
        st.success(f"API Healthy • {health_data.get('expected_feature_count', 69)} Features Loaded")
    else:
        st.error(health_err or "FastAPI backend offline.")

    blocked_now = load_blocked_ips()
    st.metric("Active Firewall Blocks", len(blocked_now))

# --- Header ---
st.title("⚡ Live Attack Scenario Simulator & Packet Monitor")
st.caption(
    "Safely launch simulated cyberattack campaigns (Port Scans, DDoS Floods, Brute-Force, Botnets) against your FastAPI IDS engine without risking your Windows host."
)

if not health_data:
    st.warning("Start the FastAPI backend (`uvicorn src.api.main:app --reload`) before launching simulations.")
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

# --- Scenario Configuration ---
with st.container(border=True):
    st.subheader("🎯 Configure Attack Campaign")
    col1, col2 = st.columns([2, 1])
    with col1:
        selected_scenario = st.selectbox(
            "Select Network Attack / Traffic Vector",
            options=list(ATTACK_SCENARIOS.keys()),
        )
        scenario_cfg = ATTACK_SCENARIOS[selected_scenario]
        st.info(scenario_cfg["description"])

    with col2:
        src_ip = st.text_input("Attacker Source IP", value=scenario_cfg["default_src_ip"])
        dst_ip = st.text_input("Target Server IP", value=scenario_cfg["default_dst_ip"])
        burst_count = st.slider("Packet Burst Count", min_value=4, max_value=20, value=8, step=2)

    launch_btn = st.button("🚀 Launch Live Traffic Simulation", type="primary", use_container_width=True)

if launch_btn and expected_features:
    blocked_rules = load_blocked_ips()
    is_ip_blocked = src_ip.strip() in blocked_rules

    st.subheader("🖥️ Live Packet Inspection Console")
    console_box = st.empty()
    progress = st.progress(0, text="Initializing packet capture stream...")
    rng = random.Random()
    terminal_lines: list[str] = []
    captured_events: list[dict[str, Any]] = []

    for step in range(1, burst_count + 1):
        now_str = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        target_port = scenario_cfg["ports"][(step - 1) % len(scenario_cfg["ports"])]

        if is_ip_blocked:
            line = (
                f"[{now_str}] DROPPED BY FIREWALL | {src_ip} -> {dst_ip}:{target_port} "
                f"| Rule: Active IP Blocklist"
            )
            terminal_lines.append(line)
            captured_events.append(
                {
                    "Timestamp": now_str,
                    "Source IP": src_ip,
                    "Target": f"{dst_ip}:{target_port}",
                    "Status": "BLOCKED (Firewall)",
                    "Detected Class": "Dropped at Perimeter",
                    "Risk Level": "BLOCKED",
                    "Confidence (%)": 100.0,
                    "Alert ID": "FW-DROP",
                }
            )
        else:
            # Inject 1 normal heartbeat packet every 4 packets during attack simulations for realism
            active_profile = (
                "BENIGN"
                if (scenario_cfg["profile"] != "BENIGN" and step % 4 == 0)
                else scenario_cfg["profile"]
            )
            active_port = 443 if active_profile == "BENIGN" else target_port
            flow_payload = synthesize_packet_flow(expected_features, active_profile, active_port, rng)
            payload = (
                {"features": flow_payload, "source_ip": src_ip.strip()}
                if uses_features_wrapper
                else flow_payload
            )
            resp, err = post_json(api_base_url, "/predict", payload)

            if resp and not err:
                pred = resp.get("prediction", "Unknown")
                cls_name = resp.get("detected_class", "Unknown")
                risk = resp.get("risk", "LOW")
                conf = round(float(resp.get("confidence", 0.0)) * 100, 1)
                alert_id = (resp.get("alert") or {}).get("alert_id", "—")
                badge = "🚨 ALERT" if pred == "Malicious" else "✅ PASS "
                line = (
                    f"[{now_str}] {badge} | {src_ip} -> {dst_ip}:{active_port} "
                    f"| Class: {cls_name:<14} | Risk: {risk:<8} | Conf: {conf}%"
                )
                terminal_lines.append(line)
                captured_events.append(
                    {
                        "Timestamp": now_str,
                        "Source IP": src_ip,
                        "Target": f"{dst_ip}:{active_port}",
                        "Status": pred,
                        "Detected Class": cls_name,
                        "Risk Level": risk,
                        "Confidence (%)": conf,
                        "Alert ID": alert_id,
                    }
                )

        console_box.code("\n".join(terminal_lines), language="text")
        progress.progress(step / burst_count, text=f"Inspecting live flow {step}/{burst_count}...")
        time.sleep(0.18)

    progress.empty()
    st.session_state["last_sim_events"] = captured_events
    st.session_state["last_sim_src_ip"] = src_ip.strip()
    st.session_state["last_sim_attack"] = scenario_cfg["profile"]

# --- Post-Simulation Summary & 1-Click Firewall Mitigation ---
if "last_sim_events" in st.session_state:
    events_df = pd.DataFrame(st.session_state["last_sim_events"])
    st.divider()
    st.subheader("📡 Captured Simulation Telemetry")

    total_pkts = len(events_df)
    blocked_pkts = int((events_df["Status"] == "BLOCKED (Firewall)").sum())
    malicious_pkts = int((events_df["Status"] == "Malicious").sum())
    normal_pkts = int((events_df["Status"] == "Normal").sum())

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Packets Simulated", total_pkts)
    k2.metric("Threats Detected", malicious_pkts)
    k3.metric("Dropped by Firewall", blocked_pkts)
    k4.metric("Normal Flows Passed", normal_pkts)

    last_ip = st.session_state.get("last_sim_src_ip", "")
    last_attack = st.session_state.get("last_sim_attack", "Intrusion")
    if malicious_pkts > 0 and last_ip:
        if last_ip in load_blocked_ips():
            st.success(f"🛡️ `{last_ip}` is currently blocked in the Firewall. Re-run the simulation above to verify packet drops!")
        else:
            if st.button(f"🚫 Block Malicious Source IP ({last_ip}) in Firewall", type="primary"):
                save_blocked_ip(
                    ip_addr=last_ip,
                    reason=f"Automated mitigation after {malicious_pkts} {last_attack} alerts",
                    attack_type=last_attack,
                )
                st.success(f"Blocked `{last_ip}`! Click **Launch Live Traffic Simulation** again to watch the firewall drop its traffic.")
                st.rerun()

    st.dataframe(events_df, use_container_width=True, hide_index=True)