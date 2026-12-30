from __future__ import annotations

import ipaddress
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
import plotly.express as px
import requests
import streamlit as st

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = DASHBOARD_DIR.parent
ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"
ALERTS_LOG_FILE = ARTIFACTS_DIR / "alerts_log.jsonl"
LABEL_ENCODER_FILE = ARTIFACTS_DIR / "label_encoder.joblib"
BLOCKLIST_FILE = PROJECT_ROOT / "configs" / "blocked_ips.json"
BLOCKED_ALERTS_FILE = PROJECT_ROOT / "configs" / "blocked_alerts.json"
LOGS_DIR = PROJECT_ROOT / "logs"
KNOWN_SIMULATOR_CLASSES = (
    "Bot",
    "DDoS",
    "DoS Hulk",
    "FTP-Patator",
    "PortScan",
    "SSH-Patator",
    "Web Attack - Brute Force",
)

if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

from auth import require_login

st.set_page_config(
    page_title="Threat Reports & Firewall | Network IDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

require_login()

DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")


def load_blocked_ips() -> dict[str, dict[str, Any]]:
    if not BLOCKLIST_FILE.exists():
        return {}
    try:
        data = json.loads(BLOCKLIST_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_all_blocked_ips(rules: dict[str, dict[str, Any]]) -> None:
    BLOCKLIST_FILE.parent.mkdir(parents=True, exist_ok=True)
    BLOCKLIST_FILE.write_text(json.dumps(rules, indent=2), encoding="utf-8")


def add_blocked_ip(ip_addr: str, reason: str, attack_type: str = "Manual Rule") -> None:
    rules = load_blocked_ips()
    clean_ip = ip_addr.strip()
    rules[clean_ip] = {
        "ip": clean_ip,
        "reason": reason.strip() or "Blocked by SOC Analyst",
        "attack_type": attack_type,
        "blocked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "status": "ACTIVE",
    }
    save_all_blocked_ips(rules)


def remove_blocked_ip(ip_addr: str) -> None:
    rules = load_blocked_ips()
    if ip_addr in rules:
        del rules[ip_addr]
        save_all_blocked_ips(rules)


def _validate_ipv4(raw_val: Any) -> str | None:
    """Return canonical IPv4 string if valid and routable/non-local, else None."""
    if raw_val is None or (isinstance(raw_val, float) and pd.isna(raw_val)):
        return None
    text = str(raw_val).strip()
    if not text or text.lower() in {"nan", "none", "api-client", "—", "-"}:
        return None
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    if str(addr) in {"127.0.0.1", "0.0.0.0"}:
        return None
    return str(addr)


def load_blocked_alerts() -> dict[str, dict[str, Any]]:
    if not BLOCKED_ALERTS_FILE.exists():
        return {}
    try:
        data = json.loads(BLOCKED_ALERTS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_all_blocked_alerts(alerts: dict[str, dict[str, Any]]) -> None:
    BLOCKED_ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    BLOCKED_ALERTS_FILE.write_text(json.dumps(alerts, indent=2), encoding="utf-8")


def add_blocked_alerts(entries: list[dict[str, Any]]) -> int:
    """Persist new mitigated alert entries to configs/blocked_alerts.json."""
    blocked = load_blocked_alerts()
    added = 0
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    for entry in entries:
        aid = str(entry.get("alert_id", "")).strip()
        if not aid or aid in blocked:
            continue
        blocked[aid] = {
            "alert_id": aid,
            "detected_class": str(entry.get("detected_class", "Unknown")).strip() or "Unknown",
            "risk": str(entry.get("risk", "UNKNOWN")).strip() or "UNKNOWN",
            "destination_port": entry.get("destination_port"),
            "reason": str(entry.get("reason", "Bulk CSV SOC Mitigation")).strip() or "Bulk CSV SOC Mitigation",
            "blocked_at": now_utc,
            "status": "BLOCKED / MITIGATED",
        }
        added += 1
    if added:
        save_all_blocked_alerts(blocked)
    return added


def remove_blocked_alert(alert_id: str) -> None:
    blocked = load_blocked_alerts()
    if alert_id in blocked:
        del blocked[alert_id]
        save_all_blocked_alerts(blocked)


def fetch_json(
    base_url: str, endpoint: str, params: dict[str, Any] | None = None
) -> tuple[Any, str | None]:
    try:
        resp = requests.get(f"{base_url.rstrip('/')}{endpoint}", params=params, timeout=10)
        resp.raise_for_status()
        return resp.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach FastAPI server at {base_url}."
    except Exception as exc:
        return None, str(exc)


def _extract_list_from_payload(payload: Any) -> list[dict[str, Any]]:
    """Extract alert records regardless of wrapper key name."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("alerts", "recent_alerts", "items", "data", "results", "records"):
            val = payload.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
        for val in payload.values():
            if isinstance(val, list) and val and isinstance(val[0], dict):
                return val
    return []


def load_attack_category_options(
    alerts_df: pd.DataFrame, class_col: str | None
) -> list[str]:
    """Load trained attack classes read-only from label_encoder.joblib plus alert classes."""
    excluded = {"benign", "normal", ""}
    categories: set[str] = set()
    loaded_from_encoder = False

    if LABEL_ENCODER_FILE.exists():
        try:
            encoder = joblib.load(LABEL_ENCODER_FILE)
            classes = getattr(encoder, "classes_", None)
            if classes is not None:
                for cls in classes:
                    name = str(cls).strip()
                    if name.lower() not in excluded:
                        categories.add(name)
                loaded_from_encoder = bool(categories)
        except Exception:
            loaded_from_encoder = False

    if not loaded_from_encoder:
        categories.update(KNOWN_SIMULATOR_CLASSES)

    if class_col and class_col in alerts_df.columns:
        for val in alerts_df[class_col].dropna():
            name = str(val).strip()
            if name.lower() not in excluded:
                categories.add(name)

    return sorted(categories)


def load_risk_tier_options(alerts_df: pd.DataFrame, risk_col: str | None) -> list[str]:
    """Return severity-ordered risk tiers, including LOW only when present in alerts."""
    options = ["CRITICAL", "HIGH", "MEDIUM"]
    if risk_col and risk_col in alerts_df.columns:
        present = {
            str(val).strip().upper()
            for val in alerts_df[risk_col].dropna()
            if str(val).strip()
        }
        if "LOW" in present:
            options.append("LOW")
        for extra in sorted(present - set(options)):
            options.append(extra)
    return options


def load_all_alerts(api_base_url: str) -> pd.DataFrame:
    """Fetch logged alerts from FastAPI /alerts, artifacts/alerts_log.jsonl, and local logs."""
    records: list[dict[str, Any]] = []

    for query_params in ({"limit": 200}, None):
        api_data, _ = fetch_json(api_base_url, "/alerts", params=query_params)
        extracted = _extract_list_from_payload(api_data)
        if extracted:
            records.extend(extracted)
            break

    candidate_files: list[Path] = []
    if ALERTS_LOG_FILE.exists():
        candidate_files.append(ALERTS_LOG_FILE)
    if LOGS_DIR.exists():
        candidate_files.extend(sorted(LOGS_DIR.rglob("*.jsonl")))
        candidate_files.extend(sorted(LOGS_DIR.rglob("*.json")))
    for root_log in (PROJECT_ROOT / "alerts_log.jsonl", PROJECT_ROOT / "alerts.jsonl"):
        if root_log.exists() and root_log not in candidate_files:
            candidate_files.append(root_log)

    for log_file in candidate_files:
        try:
            if log_file.suffix == ".jsonl":
                for line in log_file.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        parsed = json.loads(line)
                        if isinstance(parsed, dict):
                            records.append(parsed)
            else:
                loaded = json.loads(log_file.read_text(encoding="utf-8"))
                records.extend(_extract_list_from_payload(loaded))
        except Exception:
            continue

    if not records:
        sim_events = st.session_state.get("last_sim_events", [])
        for ev in sim_events:
            if ev.get("Status") == "Malicious":
                records.append(
                    {
                        "alert_id": ev.get("Alert ID", "SIM-ALERT"),
                        "timestamp": ev.get("Timestamp", ""),
                        "source_ip": ev.get("Source IP", ""),
                        "target": ev.get("Target", ""),
                        "detected_class": ev.get("Detected Class", "Unknown"),
                        "risk": ev.get("Risk Level", "MEDIUM"),
                        "confidence": round(float(ev.get("Confidence (%)", 0.0)) / 100, 4),
                    }
                )

    if not records:
        return pd.DataFrame()

    df = pd.DataFrame(records)
    if "alert_id" in df.columns:
        df = df.drop_duplicates(subset=["alert_id"], keep="first").reset_index(drop=True)
    if "timestamp" in df.columns:
        df = df.sort_values(by="timestamp", ascending=False).reset_index(drop=True)
    return df


# --- Sidebar ---
with st.sidebar:
    st.header("🛡️ SOC Control Panel")
    api_base_url = st.text_input("FastAPI Backend URL", value=DEFAULT_API_URL)
    health_data, health_err = fetch_json(api_base_url, "/health")
    if isinstance(health_data, dict) and health_data.get("status") == "healthy":
        st.success(f"API Healthy • {health_data.get('expected_feature_count', 69)} Features Loaded")
    else:
        st.error(health_err or "FastAPI backend offline.")

    if st.button("🔄 Refresh Reports & Firewall", use_container_width=True):
        st.rerun()

# --- Header ---
st.title("📑 Threat Reports & Perimeter IP Firewall")
st.caption(
    "Filter historical intrusion logs, export compliance CSV reports, and manage active IP blocklist rules."
)

tab_reports, tab_firewall = st.tabs(
    ["📊 Filterable Threat Reports & Export", "🧱 Malicious IP Blocker & Firewall"]
)

# ==============================================================================
# TAB 1: FILTERABLE THREAT REPORTS
# ==============================================================================
with tab_reports:
    alerts_df = load_all_alerts(api_base_url)

    if alerts_df.empty:
        st.info(
            "No intrusion alerts logged yet. Run a burst on the **Live Attack Simulator** or **app** page first, then click Refresh."
        )
    else:
        risk_col = next((c for c in ("risk", "risk_level", "severity") if c in alerts_df.columns), None)
        class_col = next(
            (c for c in ("detected_class", "attack_type", "prediction", "label") if c in alerts_df.columns),
            None,
        )

        f1, f2, f3 = st.columns([1.3, 1.5, 1.5])
        with f1:
            risk_options = load_risk_tier_options(alerts_df, risk_col)
            selected_risks = st.multiselect(
                "Filter by Risk Tier", options=risk_options, default=[]
            )
        with f2:
            class_options = load_attack_category_options(alerts_df, class_col)
            selected_classes = st.multiselect(
                "Filter by Attack Category", options=class_options, default=[]
            )
        with f3:
            search_term = st.text_input(
                "Search Alert ID, Port, or Keyword", placeholder="e.g., DDoS, PortScan, 80"
            )

        if not selected_risks and not selected_classes:
            st.caption(
                "No filter selected — showing all alerts. Pick a risk tier or attack category above to narrow results."
            )

        filtered = alerts_df.copy()
        if risk_col and selected_risks:
            filtered = filtered[filtered[risk_col].astype(str).isin(selected_risks)]
        if class_col and selected_classes:
            filtered = filtered[filtered[class_col].astype(str).isin(selected_classes)]
        if search_term.strip():
            term = search_term.strip().lower()
            mask = filtered.astype(str).apply(
                lambda col: col.str.lower().str.contains(term, na=False)
            ).any(axis=1)
            filtered = filtered[mask]

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Matching Alerts", len(filtered))
        crit_count = int((filtered[risk_col].astype(str) == "CRITICAL").sum()) if risk_col else 0
        high_count = int((filtered[risk_col].astype(str) == "HIGH").sum()) if risk_col else 0
        med_count = int((filtered[risk_col].astype(str) == "MEDIUM").sum()) if risk_col else 0
        m2.metric("CRITICAL Threats", crit_count)
        m3.metric("HIGH Threats", high_count)
        m4.metric("MEDIUM Threats", med_count)

        if not filtered.empty and class_col and risk_col:
            c1, c2 = st.columns(2)
            with c1:
                by_class = filtered[class_col].astype(str).value_counts().reset_index()
                by_class.columns = ["Attack Type", "Alerts"]
                fig_c = px.bar(
                    by_class,
                    x="Alerts",
                    y="Attack Type",
                    orientation="h",
                    title="Filtered Alerts by Attack Family",
                    color="Attack Type",
                    text="Alerts",
                )
                fig_c.update_layout(showlegend=False, height=320)
                st.plotly_chart(fig_c, use_container_width=True)

            with c2:
                by_risk = filtered[risk_col].astype(str).value_counts().reset_index()
                by_risk.columns = ["Risk Level", "Alerts"]
                fig_r = px.pie(
                    by_risk,
                    names="Risk Level",
                    values="Alerts",
                    hole=0.45,
                    title="Filtered Severity Share",
                    color="Risk Level",
                    color_discrete_map={
                        "CRITICAL": "#e74c3c",
                        "HIGH": "#e67e22",
                        "MEDIUM": "#f1c40f",
                        "LOW": "#2ecc71",
                    },
                )
                fig_r.update_layout(height=320)
                st.plotly_chart(fig_r, use_container_width=True)

        blocked_alerts_map = load_blocked_alerts()
        if not filtered.empty:
            if "alert_id" in filtered.columns:
                filtered["status"] = filtered["alert_id"].astype(str).apply(
                    lambda aid: "BLOCKED / MITIGATED" if aid.strip() in blocked_alerts_map else "OPEN"
                )
            else:
                filtered["status"] = "OPEN"

            if "source_ip" not in filtered.columns:
                filtered["source_ip"] = "—"
            else:
                filtered["source_ip"] = (
                    filtered["source_ip"]
                    .fillna("—")
                    .astype(str)
                    .apply(lambda v: v.strip() if v.strip() and v.strip().lower() != "none" else "—")
                )

        st.subheader("📋 Filtered Security Incident Log")
        if filtered.empty:
            st.info("No alerts recorded for the selected filters yet.")
        else:
            st.dataframe(filtered, use_container_width=True, hide_index=True)

        csv_payload = filtered.to_csv(index=False).encode("utf-8") if not filtered.empty else b""
        st.download_button(
            label=f"📥 Export Filtered Report ({len(filtered)} Alerts) as CSV",
            data=csv_payload,
            file_name=f"soc_threat_report_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
            mime="text/csv",
            type="primary",
            disabled=filtered.empty,
        )

# ==============================================================================
# TAB 2: MALICIOUS IP BLOCKER & FIREWALL
# ==============================================================================
with tab_firewall:
    st.subheader("🧱 Active Perimeter IP Blocklist")
    st.write(
        "Blocked IP addresses are enforced immediately across the **Live Attack Simulator** and logged in `configs/blocked_ips.json`."
    )

    with st.form("manual_block_form", clear_on_submit=True):
        b1, b2, b3 = st.columns([1.4, 2, 1])
        with b1:
            new_ip = st.text_input("IPv4 Address to Block", placeholder="e.g., 185.220.101.42")
        with b2:
            block_reason = st.text_input(
                "Mitigation Reason", placeholder="e.g., Repeated PortScan / DDoS source"
            )
        with b3:
            st.write("")
            block_submitted = st.form_submit_button("🚫 Block IP", type="primary", use_container_width=True)

        if block_submitted:
            valid_ip = _validate_ipv4(new_ip)
            if not valid_ip:
                st.error("Enter a valid non-local IPv4 address (e.g., 185.220.101.42) before clicking Block IP.")
            else:
                add_blocked_ip(valid_ip, block_reason, attack_type="Manual SOC Rule")
                st.success(f"Added `{valid_ip}` to the active firewall blocklist.")
                st.rerun()

    # --- Bulk Upload CSV to Block Alerts / IPs ---
    with st.expander("📂 Bulk Upload CSV to Block Alerts / IPs", expanded=False):
        st.caption(
            "Upload an exported Threat Report CSV or a standalone IP CSV (`alert_id`, `source_ip` / `ip`). "
            "Alert IDs are mitigated in `configs/blocked_alerts.json`; valid IPv4 addresses are added to `configs/blocked_ips.json`."
        )
        if "bulk_block_summary" in st.session_state:
            st.success(st.session_state.pop("bulk_block_summary"))

        bulk_csv = st.file_uploader(
            "Upload CSV file", type=["csv"], key="bulk_block_csv_uploader"
        )
        if bulk_csv is not None:
            try:
                upload_df = pd.read_csv(bulk_csv)
            except Exception as exc:
                st.error(f"Could not parse uploaded CSV: {exc}")
                upload_df = None

            if upload_df is not None and upload_df.empty:
                st.warning("Uploaded CSV is empty.")
            elif upload_df is not None:
                col_map = {str(c).strip().lower(): c for c in upload_df.columns}
                alert_col = col_map.get("alert_id")
                ip_col = col_map.get("source_ip") or col_map.get("ip")

                if not alert_col and not ip_col:
                    st.error("CSV must contain an `alert_id` column and/or a `source_ip` / `ip` column.")
                else:
                    existing_alerts = load_blocked_alerts()
                    existing_ips = load_blocked_ips()

                    new_alert_entries: list[dict[str, Any]] = []
                    already_blocked_alerts: list[str] = []
                    seen_alerts: set[str] = set()

                    if alert_col:
                        cls_col = col_map.get("detected_class") or col_map.get("attack_type")
                        rsk_col = col_map.get("risk") or col_map.get("risk_level")
                        port_col = col_map.get("destination_port") or col_map.get("port")
                        for _, row in upload_df.iterrows():
                            raw_aid = row[alert_col]
                            if pd.isna(raw_aid):
                                continue
                            aid = str(raw_aid).strip()
                            if not aid or aid in seen_alerts:
                                continue
                            seen_alerts.add(aid)
                            if aid in existing_alerts:
                                already_blocked_alerts.append(aid)
                            else:
                                raw_port = row[port_col] if port_col and pd.notna(row[port_col]) else None
                                try:
                                    port_val = int(float(raw_port)) if raw_port is not None else None
                                except (ValueError, TypeError):
                                    port_val = None
                                det_cls = (
                                    str(row[cls_col]).strip()
                                    if cls_col and pd.notna(row[cls_col])
                                    else "Unknown"
                                )
                                risk_val = (
                                    str(row[rsk_col]).strip()
                                    if rsk_col and pd.notna(row[rsk_col])
                                    else "UNKNOWN"
                                )
                                new_alert_entries.append(
                                    {
                                        "alert_id": aid,
                                        "detected_class": det_cls,
                                        "risk": risk_val,
                                        "destination_port": port_val,
                                        "reason": f"Bulk CSV Mitigation ({det_cls})",
                                    }
                                )

                    new_ip_entries: list[tuple[str, str]] = []
                    already_blocked_ips: list[str] = []
                    skipped_invalid_ips: list[str] = []
                    seen_ips: set[str] = set()

                    if ip_col:
                        cls_col = col_map.get("detected_class") or col_map.get("attack_type")
                        for _, row in upload_df.iterrows():
                            raw_ip = row[ip_col]
                            if pd.isna(raw_ip) or not str(raw_ip).strip():
                                continue
                            valid_ip = _validate_ipv4(raw_ip)
                            if not valid_ip:
                                skipped_invalid_ips.append(str(raw_ip).strip())
                                continue
                            if valid_ip in seen_ips:
                                continue
                            seen_ips.add(valid_ip)
                            if valid_ip in existing_ips and existing_ips[valid_ip].get("status") == "ACTIVE":
                                already_blocked_ips.append(valid_ip)
                            else:
                                atk = (
                                    str(row[cls_col]).strip()
                                    if cls_col and pd.notna(row[cls_col])
                                    else "Bulk CSV Rule"
                                )
                                new_ip_entries.append((valid_ip, atk))

                    p1, p2, p3 = st.columns(3)
                    p1.metric("New Alert IDs to Mitigate", len(new_alert_entries))
                    p2.metric("New Valid IPv4s to Block", len(new_ip_entries))
                    p3.metric(
                        "Already Blocked / Skipped",
                        len(already_blocked_alerts) + len(already_blocked_ips) + len(skipped_invalid_ips),
                    )

                    if new_alert_entries:
                        st.dataframe(
                            pd.DataFrame(new_alert_entries)[
                                ["alert_id", "detected_class", "risk", "destination_port"]
                            ],
                            use_container_width=True,
                            hide_index=True,
                        )
                    if new_ip_entries:
                        st.dataframe(
                            pd.DataFrame(new_ip_entries, columns=["IPv4 Address", "Category"]),
                            use_container_width=True,
                            hide_index=True,
                        )
                    if skipped_invalid_ips:
                        st.caption(
                            f"Skipped {len(skipped_invalid_ips)} non-routable/invalid IP entries (e.g., {', '.join(skipped_invalid_ips[:3])})."
                        )

                    total_new = len(new_alert_entries) + len(new_ip_entries)
                    if st.button(
                        f"🚫 Block All {total_new} Alerts / IPs",
                        key="confirm_bulk_block_btn",
                        type="primary",
                        disabled=(total_new == 0),
                    ):
                        added_alerts = add_blocked_alerts(new_alert_entries) if new_alert_entries else 0
                        added_ips = 0
                        for ip_addr, atk_type in new_ip_entries:
                            add_blocked_ip(
                                ip_addr,
                                reason="Blocked via Bulk Threat Report CSV",
                                attack_type=atk_type,
                            )
                            added_ips += 1
                        st.session_state["bulk_block_summary"] = (
                            f"Mitigated {added_alerts} alert ID(s) in `configs/blocked_alerts.json` "
                            f"and added {added_ips} IPv4 address(es) to `configs/blocked_ips.json`."
                        )
                        st.rerun()

    sim_ip = st.session_state.get("last_sim_src_ip")
    current_rules = load_blocked_ips()
    if sim_ip and sim_ip not in current_rules:
        st.warning(f"Recent simulator attacker detected: **`{sim_ip}`** (currently unblocked).")
        if st.button(f"⚡ Quick-Block {sim_ip}"):
            add_blocked_ip(sim_ip, "Flagged during Live Attack Simulation", "Simulated Attack")
            st.rerun()

    st.divider()
    if not current_rules:
        st.info("No IP addresses are currently blocked. Add an IP above or block an attacker from the Live Attack Simulator.")
    else:
        rules_list = list(current_rules.values())
        st.dataframe(pd.DataFrame(rules_list), use_container_width=True, hide_index=True)

        u1, u2 = st.columns([2, 1])
        with u1:
            ip_to_unblock = st.selectbox(
                "Select an IP to unblock", options=list(current_rules.keys())
            )
        with u2:
            st.write("")
            if st.button("✅ Unblock Selected IP", use_container_width=True):
                remove_blocked_ip(ip_to_unblock)
                st.success(f"Removed `{ip_to_unblock}` from the firewall blocklist.")
                st.rerun()

        with st.expander("💻 Optional: Equivalent Windows Defender Firewall CLI Command"):
            sample_ip = list(current_rules.keys())[0]
            st.caption(
                "On a production Windows server (Administrator PowerShell), SOC teams enforce this rule at the OS level using:"
            )
            st.code(
                f'netsh advfirewall firewall add rule name="NIDS_Block_{sample_ip}" dir=in action=block remoteip={sample_ip}',
                language="powershell",
            )

    st.divider()
    st.subheader("🛡️ Blocked / Mitigated Alert IDs")
    blocked_alerts_rules = load_blocked_alerts()
    if not blocked_alerts_rules:
        st.info("No alert IDs have been mitigated yet. Use **Bulk Upload CSV to Block Alerts / IPs** above.")
    else:
        st.dataframe(
            pd.DataFrame(list(blocked_alerts_rules.values())),
            use_container_width=True,
            hide_index=True,
        )
        ra1, ra2 = st.columns([2, 1])
        with ra1:
            alert_to_reopen = st.selectbox(
                "Select an Alert ID to reopen",
                options=list(blocked_alerts_rules.keys()),
                key="reopen_alert_select",
            )
        with ra2:
            st.write("")
            if st.button("🔓 Reopen (Unblock) Alert ID", key="reopen_alert_btn", use_container_width=True):
                remove_blocked_alert(alert_to_reopen)
                st.success(f"Reopened `{alert_to_reopen}` (removed from `configs/blocked_alerts.json`).")
                st.rerun()