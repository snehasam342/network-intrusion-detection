from __future__ import annotations

import os

import requests
import streamlit as st

DEFAULT_API_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
PROJECT_VERSION = "v1.0.0"


def _check_ai_engine_status() -> tuple[bool, str]:
    """Verify FastAPI detection engine availability via the /health endpoint."""
    base_url = os.getenv("API_BASE_URL", DEFAULT_API_URL).strip().rstrip("/")
    try:
        response = requests.get(f"{base_url}/health", timeout=1.2)
        response.raise_for_status()
        payload = response.json()
        if (
            isinstance(payload, dict)
            and payload.get("status") == "healthy"
            and bool(payload.get("model_loaded"))
            and bool(payload.get("pipeline_loaded"))
        ):
            return True, "AI ENGINE ONLINE"
    except requests.exceptions.RequestException:
        pass
    except ValueError:
        pass
    return False, "AI ENGINE OFFLINE"


def _trigger_login() -> None:
    """Transition from the pre-login landing page to the operator sign-in gate."""
    st.session_state["show_login"] = True
    st.rerun()


def render_landing_page() -> None:
    """Render the enterprise cybersecurity SaaS landing page before operator Sign In."""
    engine_online, engine_status_label = _check_ai_engine_status()
    status_modifier = "online" if engine_online else "offline"

    st.markdown(
        """<style>
[data-testid="stSidebar"] {display: none !important;}
[data-testid="collapsedControl"] {display: none !important;}
html {
scroll-behavior: smooth;
}
html, body, .stApp, [data-testid="stAppViewContainer"], .main {
overflow-x: hidden !important;
max-width: 100% !important;
}
.stApp {
background:
radial-gradient(circle at 15% 10%, rgba(37, 99, 235, 0.14) 0%, transparent 42%),
radial-gradient(circle at 85% 18%, rgba(0, 212, 255, 0.09) 0%, transparent 38%),
linear-gradient(180deg, #050914 0%, #070d1f 55%, #050814 100%) !important;
}
.main .block-container {
max-width: 1200px;
width: 100%;
padding-top: 1.5rem;
padding-bottom: 1.25rem;
box-sizing: border-box;
}
[data-testid="stHorizontalBlock"] {
max-width: 100%;
}
[data-testid="column"] {
min-width: 0 !important;
}
.saas-header-bar,
.hero-visual-card,
.nids-blades-section,
.nids-blades-row,
.nids-blade,
.saas-footer,
.visual-meta-row,
.visual-meta-cell {
box-sizing: border-box;
max-width: 100%;
min-width: 0;
}
.saas-header-bar {
display: flex;
justify-content: space-between;
align-items: center;
flex-wrap: wrap;
gap: 1rem;
padding: 0.8rem 1.25rem;
background: rgba(8, 13, 28, 0.88);
border: 1px solid rgba(56, 189, 248, 0.18);
border-radius: 10px;
box-shadow: 0 6px 20px rgba(2, 6, 23, 0.42);
backdrop-filter: blur(10px);
}
.saas-brand {
display: flex;
align-items: center;
gap: 0.75rem;
min-width: 0;
}
.saas-brand-text {
font-family: 'Orbitron', sans-serif;
font-size: 0.98rem;
font-weight: 700;
letter-spacing: 0.06em;
color: #f8fafc;
line-height: 1.2;
}
.saas-brand-sub {
font-family: 'JetBrains Mono', monospace;
font-size: 0.66rem;
color: #94a3b8;
letter-spacing: 0.08em;
text-transform: uppercase;
margin-top: 0.15rem;
}
.saas-status-badge {
display: inline-flex;
align-items: center;
gap: 0.5rem;
padding: 0.36rem 0.85rem;
border-radius: 8px;
font-family: 'JetBrains Mono', monospace;
font-size: 0.72rem;
font-weight: 600;
letter-spacing: 0.05em;
white-space: nowrap;
}
.saas-status-badge.online {
color: #34d399;
background: rgba(16, 185, 129, 0.08);
border: 1px solid rgba(52, 211, 153, 0.28);
}
.saas-status-badge.offline {
color: #f87171;
background: rgba(239, 68, 68, 0.08);
border: 1px solid rgba(248, 113, 113, 0.28);
}
.saas-status-dot {
width: 7px;
height: 7px;
border-radius: 50%;
flex-shrink: 0;
}
.saas-status-badge.online .saas-status-dot {
background: #34d399;
}
.saas-status-badge.offline .saas-status-dot {
background: #f87171;
}
.hero-kicker {
display: inline-block;
padding: 0.28rem 0.75rem;
border-radius: 6px;
background: rgba(56, 189, 248, 0.08);
border: 1px solid rgba(56, 189, 248, 0.26);
font-family: 'JetBrains Mono', monospace;
font-size: 0.71rem;
font-weight: 600;
letter-spacing: 0.09em;
text-transform: uppercase;
color: #38bdf8;
margin-top: 1.5rem;
margin-bottom: 1.05rem;
}
.saas-hero-title {
font-family: 'Orbitron', sans-serif !important;
font-size: clamp(1.9rem, 3.0vw, 2.6rem);
font-weight: 800 !important;
line-height: 1.18;
letter-spacing: 0.015em;
margin: 0 0 1.05rem 0;
background: none !important;
-webkit-background-clip: unset !important;
-webkit-text-fill-color: #f8fafc !important;
color: #f8fafc !important;
text-shadow: none !important;
}
.saas-hero-title .hero-accent {
color: #38bdf8 !important;
-webkit-text-fill-color: #38bdf8 !important;
}
.saas-hero-desc {
font-family: 'Rajdhani', sans-serif;
font-size: 1.15rem;
line-height: 1.55;
color: #94a3b8;
margin: 0 0 1.6rem 0;
max-width: 540px;
}
.hero-secondary-link {
display: inline-flex;
align-items: center;
justify-content: center;
width: 100%;
padding: 0.52rem 0.75rem;
font-family: 'Rajdhani', sans-serif;
font-size: 1.0rem;
font-weight: 600;
letter-spacing: 0.04em;
color: #cbd5e1 !important;
text-decoration: none !important;
border: 1px solid rgba(56, 189, 248, 0.28);
border-radius: 8px;
background: rgba(15, 23, 42, 0.55);
text-align: center;
box-sizing: border-box;
cursor: pointer;
transition: border-color 0.2s ease, color 0.2s ease, background 0.2s ease;
}
.hero-secondary-link:hover {
color: #38bdf8 !important;
border-color: rgba(56, 189, 248, 0.65);
background: rgba(56, 189, 248, 0.08);
text-decoration: none !important;
}
#core-capabilities {
scroll-margin-top: 1.5rem;
}
.hero-visual-card {
background: radial-gradient(circle at 50% 45%, rgba(56, 189, 248, 0.08) 0%, rgba(8, 13, 28, 0.96) 72%);
border: 1px solid rgba(56, 189, 248, 0.22);
border-radius: 12px;
padding: 1.15rem 1.25rem;
box-shadow: 0 16px 36px rgba(2, 6, 23, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.04);
margin-top: 1.1rem;
overflow: hidden;
}
.visual-card-header {
display: flex;
justify-content: space-between;
align-items: center;
gap: 0.5rem;
font-family: 'JetBrains Mono', monospace;
font-size: 0.71rem;
color: #94a3b8;
padding-bottom: 0.7rem;
border-bottom: 1px solid rgba(56, 189, 248, 0.14);
margin-bottom: 0.85rem;
}
.visual-card-header span.tag {
color: #38bdf8;
font-weight: 600;
}
.visual-svg-wrap {
width: 100%;
display: flex;
justify-content: center;
overflow: hidden;
}
.visual-svg-wrap svg {
width: 100%;
max-width: 460px;
height: auto;
display: block;
}
.kpi-micro-label {
font-family: 'JetBrains Mono', monospace;
font-size: 0.66rem;
font-weight: 600;
letter-spacing: 0.1em;
text-transform: uppercase;
color: #64748b;
margin: 1.05rem 0 0.4rem 0;
}
.kpi-strip {
display: grid;
grid-template-columns: repeat(4, minmax(0, 1fr));
width: 100%;
background: linear-gradient(155deg, rgba(10, 17, 36, 0.90) 0%, rgba(6, 11, 26, 0.95) 100%);
border: 1px solid rgba(56, 189, 248, 0.20);
border-radius: 10px;
box-shadow: 0 10px 26px rgba(2, 6, 23, 0.42);
overflow: hidden;
box-sizing: border-box;
}
.kpi-cell {
display: flex;
align-items: center;
gap: 0.75rem;
padding: 0.95rem 1.05rem;
border-right: 1px solid rgba(56, 189, 248, 0.14);
min-width: 0;
box-sizing: border-box;
}
.kpi-cell:last-child {
border-right: none;
}
.kpi-icon-inline {
width: 30px;
height: 30px;
border-radius: 7px;
background: rgba(37, 99, 235, 0.12);
border: 1px solid rgba(56, 189, 248, 0.24);
display: inline-flex;
align-items: center;
justify-content: center;
flex-shrink: 0;
}
.kpi-text {
display: flex;
flex-direction: column;
min-width: 0;
}
.kpi-val {
font-family: 'Orbitron', sans-serif;
font-size: 1.18rem;
font-weight: 800;
color: #f8fafc;
line-height: 1.15;
white-space: nowrap;
}
.kpi-val.algo {
font-size: 0.95rem;
letter-spacing: 0.02em;
}
.kpi-sub {
font-family: 'Rajdhani', sans-serif;
font-size: 0.9rem;
font-weight: 600;
color: #94a3b8;
line-height: 1.2;
white-space: nowrap;
}
/* === Interactive Glass Blades Workflow Showcase (.nids-blades-*) === */
.nids-blades-section {
margin-top: 1.35rem;
width: 100%;
}
.nids-blades-header {
display: flex;
align-items: flex-end;
justify-content: space-between;
flex-wrap: wrap;
gap: 0.5rem 1rem;
margin-bottom: 0.75rem;
}
.nids-blades-eyebrow {
font-family: 'JetBrains Mono', monospace;
font-size: 0.66rem;
font-weight: 600;
letter-spacing: 0.14em;
text-transform: uppercase;
color: #38bdf8;
margin-bottom: 0.18rem;
}
.nids-blades-title {
font-family: 'Orbitron', sans-serif !important;
font-size: 1.16rem !important;
font-weight: 700 !important;
letter-spacing: 0.03em !important;
color: #f8fafc !important;
-webkit-text-fill-color: #f8fafc !important;
margin: 0 !important;
line-height: 1.2 !important;
}
.nids-blades-hint {
display: inline-flex;
align-items: center;
gap: 0.42rem;
padding: 0.24rem 0.68rem;
border-radius: 999px;
background: rgba(15, 23, 42, 0.55);
border: 1px solid rgba(148, 163, 184, 0.22);
font-family: 'JetBrains Mono', monospace;
font-size: 0.64rem;
letter-spacing: 0.06em;
color: #94a3b8;
white-space: nowrap;
}
.nids-blades-hint-dot {
width: 6px;
height: 6px;
border-radius: 50%;
background: #22d3ee;
box-shadow: 0 0 8px rgba(34, 211, 238, 0.8);
}
.nids-blades-row {
display: flex;
align-items: stretch;
gap: 10px;
height: 222px;
width: 100%;
}
.nids-b1 {
--blade-accent: #22d3ee;
--blade-accent-soft: rgba(34, 211, 238, 0.16);
--blade-accent-border: rgba(34, 211, 238, 0.48);
--blade-accent-tint: rgba(34, 211, 238, 0.09);
}
.nids-b2 {
--blade-accent: #3b82f6;
--blade-accent-soft: rgba(59, 130, 246, 0.18);
--blade-accent-border: rgba(59, 130, 246, 0.50);
--blade-accent-tint: rgba(59, 130, 246, 0.09);
}
.nids-b3 {
--blade-accent: #fb7185;
--blade-accent-soft: rgba(251, 113, 133, 0.17);
--blade-accent-border: rgba(251, 113, 133, 0.48);
--blade-accent-tint: rgba(251, 113, 133, 0.09);
}
.nids-b4 {
--blade-accent: #10b981;
--blade-accent-soft: rgba(16, 185, 129, 0.17);
--blade-accent-border: rgba(16, 185, 129, 0.48);
--blade-accent-tint: rgba(16, 185, 129, 0.09);
}
.nids-blade {
position: relative;
flex: 0.88;
min-width: 0;
overflow: hidden;
border-radius: 14px;
background:
radial-gradient(circle at 88% 22%, var(--blade-accent-soft) 0%, transparent 56%),
linear-gradient(165deg, rgba(16, 24, 48, 0.74) 0%, rgba(8, 12, 26, 0.88) 100%);
border: 1px solid rgba(148, 163, 184, 0.16);
backdrop-filter: blur(14px);
-webkit-backdrop-filter: blur(14px);
box-shadow: 0 10px 28px rgba(2, 6, 23, 0.36), inset 0 1px 0 rgba(255, 255, 255, 0.06);
cursor: pointer;
outline: none;
transition: flex 0.48s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.32s ease, box-shadow 0.32s ease;
}
.nids-blade::before {
content: "";
position: absolute;
top: 0;
left: 14px;
right: 14px;
height: 2px;
border-radius: 0 0 4px 4px;
background: linear-gradient(90deg, transparent 0%, var(--blade-accent) 50%, transparent 100%);
opacity: 0.55;
transition: opacity 0.32s ease;
z-index: 4;
}
.nids-blade::after {
content: "";
position: absolute;
inset: 0;
background: linear-gradient(125deg, rgba(255, 255, 255, 0.05) 0%, transparent 38%, var(--blade-accent-tint) 100%);
pointer-events: none;
opacity: 0.45;
z-index: 1;
}
.nids-blade:first-child {
flex: 3.1;
border-color: var(--blade-accent-border);
box-shadow: 0 14px 34px rgba(2, 6, 23, 0.48), inset 0 1px 0 rgba(255, 255, 255, 0.07);
}
.nids-blade:first-child::before {
opacity: 1;
}
.nids-blades-row:has(.nids-blade:not(:first-child):hover) .nids-blade:first-child,
.nids-blades-row:has(.nids-blade:not(:first-child):focus-visible) .nids-blade:first-child {
flex: 0.88;
border-color: rgba(148, 163, 184, 0.16);
box-shadow: 0 10px 28px rgba(2, 6, 23, 0.36), inset 0 1px 0 rgba(255, 255, 255, 0.05);
}
.nids-blades-row:has(.nids-blade:not(:first-child):hover) .nids-blade:first-child::before,
.nids-blades-row:has(.nids-blade:not(:first-child):focus-visible) .nids-blade:first-child::before {
opacity: 0.55;
}
.nids-blades-row .nids-blade:hover,
.nids-blades-row .nids-blade:focus-visible {
flex: 3.1;
border-color: var(--blade-accent-border);
box-shadow: 0 14px 34px rgba(2, 6, 23, 0.52), inset 0 1px 0 rgba(255, 255, 255, 0.08);
}
.nids-blades-row .nids-blade:hover::before,
.nids-blades-row .nids-blade:focus-visible::before {
opacity: 1;
}
.nids-blades-row .nids-blade:focus-visible {
outline: 1px solid var(--blade-accent);
outline-offset: 2px;
}
.nids-blade-collapsed {
position: absolute;
inset: 0;
padding: 1.15rem 0.65rem 1.15rem 0.65rem;
display: flex;
flex-direction: column;
align-items: center;
justify-content: space-between;
z-index: 3;
opacity: 1;
pointer-events: auto;
transition: opacity 0.24s ease 0.18s;
}
.nids-blade-num-sm {
font-family: 'Orbitron', sans-serif;
font-size: 0.94rem;
font-weight: 800;
letter-spacing: 0.08em;
color: rgba(248, 250, 252, 0.78);
}
.nids-blade-icon-orb {
width: 44px;
height: 44px;
border-radius: 13px;
background: var(--blade-accent-tint);
border: 1px solid var(--blade-accent-border);
display: inline-flex;
align-items: center;
justify-content: center;
box-shadow: 0 0 22px var(--blade-accent-soft);
}
.nids-blade-stage-stack {
display: flex;
flex-direction: column;
align-items: center;
gap: 0.35rem;
width: 100%;
}
.nids-blade-stage-bar {
width: 22px;
height: 2px;
border-radius: 999px;
background: var(--blade-accent);
box-shadow: 0 0 8px var(--blade-accent-soft);
opacity: 0.85;
}
.nids-blade-stage-label {
font-family: 'JetBrains Mono', monospace;
font-size: 0.7rem;
font-weight: 700;
letter-spacing: 0.14em;
text-transform: uppercase;
color: #e2e8f0;
white-space: nowrap;
}
.nids-blade-expanded {
position: absolute;
inset: 0;
padding: 1.25rem 1.35rem;
display: flex;
flex-direction: column;
justify-content: space-between;
z-index: 2;
opacity: 0;
transform: translateY(10px);
pointer-events: none;
transition: opacity 0.14s ease, transform 0.18s ease;
}
.nids-blade:first-child .nids-blade-collapsed {
opacity: 0;
pointer-events: none;
transition: opacity 0.12s ease;
}
.nids-blade:first-child .nids-blade-expanded {
opacity: 1;
transform: translateY(0);
pointer-events: auto;
transition: opacity 0.3s ease 0.16s, transform 0.32s ease 0.16s;
}
.nids-blades-row:has(.nids-blade:not(:first-child):hover) .nids-blade:first-child .nids-blade-collapsed,
.nids-blades-row:has(.nids-blade:not(:first-child):focus-visible) .nids-blade:first-child .nids-blade-collapsed {
opacity: 1;
pointer-events: auto;
transition: opacity 0.24s ease 0.2s;
}
.nids-blades-row:has(.nids-blade:not(:first-child):hover) .nids-blade:first-child .nids-blade-expanded,
.nids-blades-row:has(.nids-blade:not(:first-child):focus-visible) .nids-blade:first-child .nids-blade-expanded {
opacity: 0;
transform: translateY(10px);
pointer-events: none;
transition: opacity 0.12s ease, transform 0.16s ease;
}
.nids-blades-row .nids-blade:hover .nids-blade-collapsed,
.nids-blades-row .nids-blade:focus-visible .nids-blade-collapsed {
opacity: 0;
pointer-events: none;
transition: opacity 0.1s ease;
}
.nids-blades-row .nids-blade:hover .nids-blade-expanded,
.nids-blades-row .nids-blade:focus-visible .nids-blade-expanded {
opacity: 1;
transform: translateY(0);
pointer-events: auto;
transition: opacity 0.3s ease 0.16s, transform 0.32s ease 0.16s;
}
.nids-blade-watermark {
position: absolute;
right: 16px;
bottom: -14px;
font-family: 'Orbitron', sans-serif;
font-size: 5.2rem;
font-weight: 900;
line-height: 1;
letter-spacing: -0.02em;
color: rgba(255, 255, 255, 0.05);
pointer-events: none;
user-select: none;
z-index: 0;
}
.nids-blade-art {
position: absolute;
top: 0;
right: 0;
bottom: 0;
width: 50%;
display: flex;
align-items: center;
justify-content: flex-end;
pointer-events: none;
z-index: 1;
-webkit-mask-image: linear-gradient(90deg, transparent 0%, #000 32%, #000 100%);
mask-image: linear-gradient(90deg, transparent 0%, #000 32%, #000 100%);
}
.nids-blade-art svg {
width: 100%;
height: 100%;
display: block;
}
.nids-blade-copy {
position: relative;
z-index: 2;
max-width: 62%;
display: flex;
flex-direction: column;
gap: 0.42rem;
}
.nids-blade-tag {
display: inline-flex;
align-items: center;
gap: 0.42rem;
font-family: 'JetBrains Mono', monospace;
font-size: 0.66rem;
font-weight: 700;
letter-spacing: 0.1em;
text-transform: uppercase;
color: var(--blade-accent);
}
.nids-blade-tag-dot {
width: 6px;
height: 6px;
border-radius: 50%;
background: var(--blade-accent);
box-shadow: 0 0 8px var(--blade-accent);
flex-shrink: 0;
}
.nids-blade-heading {
font-family: 'Orbitron', sans-serif !important;
font-size: 1.08rem !important;
font-weight: 700 !important;
color: #f8fafc !important;
letter-spacing: 0.02em;
line-height: 1.25;
margin: 0 !important;
}
.nids-blade-desc {
font-family: 'Rajdhani', sans-serif !important;
font-size: 1.02rem !important;
font-weight: 500;
line-height: 1.38;
color: #b4c6dc !important;
margin: 0 !important;
}
.nids-blade-chip-row {
position: relative;
z-index: 2;
display: flex;
align-items: center;
gap: 0.6rem;
}
.nids-blade-chip {
display: inline-flex;
align-items: center;
gap: 0.4rem;
padding: 0.25rem 0.65rem;
border-radius: 6px;
background: var(--blade-accent-tint);
border: 1px solid var(--blade-accent-border);
font-family: 'JetBrains Mono', monospace;
font-size: 0.64rem;
font-weight: 600;
letter-spacing: 0.08em;
text-transform: uppercase;
color: var(--blade-accent);
white-space: nowrap;
}
/* Subtle ambient SVG animations */
@keyframes nidsPulseRing {
0% { transform: scale(0.75); opacity: 0.8; }
100% { transform: scale(2.25); opacity: 0; }
}
@keyframes nidsScanSweep {
0% { transform: translateX(0px); opacity: 0; }
25% { opacity: 0.72; }
75% { opacity: 0.72; }
100% { transform: translateX(270px); opacity: 0; }
}
@keyframes nidsSonarSpin {
0% { transform: rotate(0deg); }
100% { transform: rotate(360deg); }
}
@keyframes nidsArcPulse {
0%, 100% { opacity: 0.45; }
50% { opacity: 0.95; }
}
.nids-pulse-ring {
transform-box: fill-box;
transform-origin: center;
animation: nidsPulseRing 2.6s ease-out infinite;
}
.nids-scan-bar {
animation: nidsScanSweep 3.8s ease-in-out infinite;
}
.nids-sonar-rotor {
transform-box: view-box;
transform-origin: 152px 108px;
animation: nidsSonarSpin 6.5s linear infinite;
}
.nids-arc-glow {
animation: nidsArcPulse 3.2s ease-in-out infinite;
}
/* === Footer === */
.saas-footer {
margin-top: 1.2rem;
padding: 0.8rem 1rem 0.65rem 1rem;
background: rgba(8, 13, 28, 0.88);
border: 1px solid rgba(56, 189, 248, 0.16);
border-top: 1px solid rgba(56, 189, 248, 0.30);
border-radius: 10px;
width: 100%;
box-sizing: border-box;
}
.footer-acc-grid {
display: grid;
grid-template-columns: repeat(4, minmax(0, 1fr));
gap: 0.6rem;
width: 100%;
align-items: start;
}
.footer-acc-box {
background: rgba(11, 19, 40, 0.85);
border: 1px solid rgba(56, 189, 248, 0.18);
border-radius: 8px;
overflow: hidden;
min-width: 0;
transition: border-color 0.2s ease;
}
.footer-acc-box:hover,
.footer-acc-box[open] {
border-color: rgba(56, 189, 248, 0.42);
}
.footer-acc-summary {
display: flex;
align-items: center;
justify-content: space-between;
gap: 0.45rem;
padding: 0.48rem 0.7rem;
cursor: pointer;
list-style: none;
user-select: none;
font-family: 'Orbitron', sans-serif;
font-size: 0.69rem;
font-weight: 700;
letter-spacing: 0.06em;
color: #e2e8f0;
}
.footer-acc-summary::-webkit-details-marker {
display: none;
}
.footer-acc-title-wrap {
display: inline-flex;
align-items: center;
gap: 0.42rem;
min-width: 0;
}
.footer-acc-chevron {
flex-shrink: 0;
color: #38bdf8;
transition: transform 0.2s ease;
}
.footer-acc-box[open] .footer-acc-chevron {
transform: rotate(180deg);
}
.footer-acc-list {
display: flex;
flex-direction: column;
gap: 0.26rem;
padding: 0.4rem 0.7rem 0.55rem 0.7rem;
border-top: 1px solid rgba(56, 189, 248, 0.12);
background: rgba(6, 11, 25, 0.65);
}
.footer-acc-item,
.footer-acc-link {
font-family: 'Rajdhani', sans-serif;
font-size: 0.88rem;
line-height: 1.3;
color: #94a3b8 !important;
text-decoration: none !important;
}
.footer-acc-link:hover {
color: #38bdf8 !important;
text-decoration: none !important;
}
.footer-strip {
margin-top: 0.65rem;
padding-top: 0.55rem;
border-top: 1px solid rgba(56, 189, 248, 0.12);
display: flex;
justify-content: space-between;
align-items: center;
flex-wrap: wrap;
gap: 0.4rem 1rem;
}
.footer-strip-left {
display: inline-flex;
align-items: center;
gap: 0.55rem;
flex-wrap: wrap;
}
.footer-brand {
font-family: 'Orbitron', sans-serif;
font-size: 0.74rem;
font-weight: 700;
letter-spacing: 0.06em;
color: #f8fafc;
}
.footer-version {
padding: 0.1rem 0.45rem;
border-radius: 5px;
background: rgba(37, 99, 235, 0.14);
border: 1px solid rgba(56, 189, 248, 0.25);
font-family: 'JetBrains Mono', monospace;
font-size: 0.66rem;
color: #38bdf8;
font-weight: 600;
}
.footer-copy {
font-family: 'Rajdhani', sans-serif;
font-size: 0.84rem;
color: #64748b;
}
@media (max-width: 900px) {
.nids-blades-row {
flex-direction: column;
height: auto;
}
.nids-blade,
.nids-blade:first-child,
.nids-blades-row:has(.nids-blade:not(:first-child):hover) .nids-blade:first-child,
.nids-blades-row:has(.nids-blade:not(:first-child):focus-visible) .nids-blade:first-child,
.nids-blades-row .nids-blade:hover,
.nids-blades-row .nids-blade:focus-visible {
flex: none;
width: 100%;
min-height: 158px;
}
.nids-blade-collapsed {
display: none !important;
}
.nids-blade-expanded,
.nids-blade:first-child .nids-blade-expanded,
.nids-blades-row:has(.nids-blade:not(:first-child):hover) .nids-blade:first-child .nids-blade-expanded,
.nids-blades-row:has(.nids-blade:not(:first-child):focus-visible) .nids-blade:first-child .nids-blade-expanded {
position: relative;
opacity: 1 !important;
transform: none !important;
pointer-events: auto !important;
gap: 0.85rem;
}
.nids-blade-copy {
max-width: 78%;
}
.nids-blade-art {
opacity: 0.45;
width: 56%;
}
.nids-blades-hint {
display: none;
}
.footer-acc-grid {
grid-template-columns: repeat(2, minmax(0, 1fr));
}
}
@media (max-width: 560px) {
.footer-acc-grid {
grid-template-columns: 1fr;
}
}
@media (max-width: 640px) {
.kpi-strip {
grid-template-columns: repeat(2, minmax(0, 1fr));
}
.kpi-cell {
border-right: none;
border-bottom: 1px solid rgba(56, 189, 248, 0.14);
}
.visual-meta-row {
grid-template-columns: 1fr;
}
.saas-header-bar {
flex-direction: column;
align-items: flex-start;
}
}
@media (prefers-reduced-motion: reduce) {
.nids-blade,
.nids-blade::before,
.nids-blade-collapsed,
.nids-blade-expanded {
transition: none !important;
}
.nids-pulse-ring,
.nids-scan-bar,
.nids-sonar-rotor,
.nids-arc-glow {
animation: none !important;
}
}
</style>""",
        unsafe_allow_html=True,
    )

    # 1. PROFESSIONAL HEADER
    header_left, header_right = st.columns([4.4, 1.0], vertical_alignment="center")
    with header_left:
        st.html(
            f"""
<div class="saas-header-bar">
    <div class="saas-brand">
        <svg width="28" height="28" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
            <path d="M18 3L5 8.5V17.2C5 25.1 10.55 32.35 18 34.5C25.45 32.35 31 25.1 31 17.2V8.5L18 3Z" fill="rgba(56, 189, 248, 0.10)" stroke="#38bdf8" stroke-width="1.75"/>
            <path d="M18 9.5L11 12.5V17.4C11 22.1 14 26.2 18 27.7C22 26.2 25 22.1 25 17.4V12.5L18 9.5Z" fill="none" stroke="rgba(56, 189, 248, 0.45)" stroke-width="1.2"/>
            <circle cx="18" cy="18" r="2.5" fill="#38bdf8"/>
        </svg>
        <div>
            <div class="saas-brand-text">NETWORK INTRUSION DETECTION</div>
            <div class="saas-brand-sub">AI-POWERED NETWORK SECURITY PLATFORM</div>
        </div>
    </div>
    <div class="saas-status-badge {status_modifier}">
        <span class="saas-status-dot"></span>
        <span>{engine_status_label}</span>
    </div>
</div>
"""
        )
    with header_right:
        if st.button("Sign In", key="landing_nav_signin", type="primary", use_container_width=True):
            _trigger_login()

    # 2. HERO SECTION
    hero_left, hero_right = st.columns([1.12, 1.0], gap="large", vertical_alignment="center")
    with hero_left:
        st.html(
            """
<div class="hero-kicker">AI-POWERED NETWORK SECURITY</div>
<h1 class="saas-hero-title">Intelligent Network <span class="hero-accent">Threat Detection</span> &amp; Response</h1>
<p class="saas-hero-desc">
Detect suspicious network activity, identify malicious traffic, and analyze potential cyber threats using machine learning.
</p>
"""
        )
        cta_primary_col, cta_secondary_col = st.columns([1.45, 0.95], vertical_alignment="center")
        with cta_primary_col:
            if st.button(
                "Access SOC Dashboard →",
                key="hero_cta_dashboard",
                type="primary",
                use_container_width=True,
            ):
                _trigger_login()
        with cta_secondary_col:
            st.markdown(
                '<a class="hero-secondary-link" href="#core-capabilities">Explore Platform</a>',
                unsafe_allow_html=True,
            )

    with hero_right:
        st.markdown(
            """<div class="hero-visual-card">
<div class="visual-card-header">
<span>NETWORK SECURITY ARCHITECTURE</span>
<span class="tag">ACTIVE TELEMETRY</span>
</div>
<div class="visual-svg-wrap">
<svg viewBox="0 0 460 260" width="460" height="260" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Network Security Shield and Telemetry Nodes">
<defs>
<radialGradient id="shieldGlow" cx="50%" cy="50%" r="50%">
<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.28"/>
<stop offset="65%" stop-color="#2563eb" stop-opacity="0.10"/>
<stop offset="100%" stop-color="#050914" stop-opacity="0"/>
</radialGradient>
<linearGradient id="flowLine" x1="0%" y1="0%" x2="100%" y2="0%">
<stop offset="0%" stop-color="#2563eb" stop-opacity="0.45"/>
<stop offset="50%" stop-color="#38bdf8" stop-opacity="0.9"/>
<stop offset="100%" stop-color="#2563eb" stop-opacity="0.45"/>
</linearGradient>
</defs>
<g stroke="rgba(56, 189, 248, 0.08)" stroke-width="1">
<line x1="0" y1="52" x2="460" y2="52"/>
<line x1="0" y1="104" x2="460" y2="104"/>
<line x1="0" y1="156" x2="460" y2="156"/>
<line x1="0" y1="208" x2="460" y2="208"/>
<line x1="92" y1="0" x2="92" y2="260"/>
<line x1="184" y1="0" x2="184" y2="260"/>
<line x1="276" y1="0" x2="276" y2="260"/>
<line x1="368" y1="0" x2="368" y2="260"/>
</g>
<circle cx="230" cy="130" r="90" fill="url(#shieldGlow)"/>
<circle cx="230" cy="130" r="76" fill="none" stroke="rgba(56, 189, 248, 0.18)" stroke-width="1" stroke-dasharray="4 4"/>
<path d="M108 66 C152 66, 168 112, 198 118" fill="none" stroke="url(#flowLine)" stroke-width="1.6"/>
<path d="M108 194 C152 194, 168 148, 198 142" fill="none" stroke="url(#flowLine)" stroke-width="1.6"/>
<path d="M352 66 C308 66, 292 112, 262 118" fill="none" stroke="url(#flowLine)" stroke-width="1.6"/>
<path d="M352 194 C308 194, 292 148, 262 142" fill="none" stroke="rgba(248, 113, 113, 0.65)" stroke-width="1.6" stroke-dasharray="4 3"/>
<path d="M230 76 L186 95 V130 C186 159 205 184 230 192 C255 184 274 159 274 130 V95 L230 76 Z" fill="#0d1730" stroke="#38bdf8" stroke-width="2"/>
<path d="M230 88 L198 102 V130 C198 152 212 170 230 177 C248 170 262 152 262 130 V102 L230 88 Z" fill="rgba(37, 99, 235, 0.16)" stroke="rgba(56, 189, 248, 0.45)" stroke-width="1.1"/>
<text x="230" y="128" text-anchor="middle" fill="#f8fafc" font-family="Orbitron, sans-serif" font-size="11" font-weight="700">NIDS</text>
<text x="230" y="144" text-anchor="middle" fill="#38bdf8" font-family="JetBrains Mono, monospace" font-size="7.5" font-weight="600">ML ENGINE</text>
<g>
<rect x="16" y="46" width="92" height="40" rx="7" fill="#0a1226" stroke="#2563eb" stroke-width="1.2"/>
<circle cx="28" cy="60" r="3" fill="#38bdf8"/>
<text x="36" y="63" fill="#e2e8f0" font-family="JetBrains Mono, monospace" font-size="8.5" font-weight="600">FLOW INGEST</text>
<text x="26" y="77" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="7.5">69 FEATURES</text>
<rect x="16" y="174" width="92" height="40" rx="7" fill="#0a1226" stroke="#2563eb" stroke-width="1.2"/>
<circle cx="28" cy="188" r="3" fill="#34d399"/>
<text x="36" y="191" fill="#e2e8f0" font-family="JetBrains Mono, monospace" font-size="8.5" font-weight="600">INSPECTION</text>
<text x="26" y="205" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="7.5">BENIGN: PASS</text>
<rect x="352" y="46" width="92" height="40" rx="7" fill="#0a1226" stroke="#38bdf8" stroke-width="1.2"/>
<circle cx="364" cy="60" r="3" fill="#38bdf8"/>
<text x="372" y="63" fill="#e2e8f0" font-family="JetBrains Mono, monospace" font-size="8.5" font-weight="600">CLASSIFIER</text>
<text x="362" y="77" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="7.5">15 CLASSES</text>
<rect x="352" y="174" width="92" height="40" rx="7" fill="#131224" stroke="rgba(248, 113, 113, 0.75)" stroke-width="1.2"/>
<circle cx="364" cy="188" r="3" fill="#f87171"/>
<text x="372" y="191" fill="#fca5a5" font-family="JetBrains Mono, monospace" font-size="8.5" font-weight="600">THREAT ALERT</text>
<text x="362" y="205" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="7.5">RISK ESCALATE</text>
</g>
</svg>
</div>
</div>""",
            unsafe_allow_html=True,
        )

    # 3. CORE CAPABILITIES (Interactive Glass Blades — Pure CSS Accordion)
    st.markdown(
        """<div class="nids-blades-section" id="core-capabilities">
<div class="nids-blades-header">
<div>
<div class="nids-blades-eyebrow">WORKFLOW</div>
<h2 class="nids-blades-title">Core Security Workflow</h2>
</div>
<span class="nids-blades-hint"><span class="nids-blades-hint-dot"></span>Hover a stage to inspect</span>
</div>
<div class="nids-blades-row">
<div class="nids-blade nids-b1" tabindex="0">
<div class="nids-blade-collapsed">
<span class="nids-blade-num-sm">01</span>
<span class="nids-blade-icon-orb">
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
</span>
<div class="nids-blade-stage-stack">
<span class="nids-blade-stage-bar"></span>
<span class="nids-blade-stage-label">LIVE</span>
</div>
</div>
<div class="nids-blade-expanded">
<span class="nids-blade-watermark">01</span>
<div class="nids-blade-art">
<svg viewBox="0 0 260 210" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs>
<linearGradient id="nidsBladeWaveFill1" x1="0%" y1="0%" x2="0%" y2="100%">
<stop offset="0%" stop-color="#22d3ee" stop-opacity="0.28"/>
<stop offset="100%" stop-color="#22d3ee" stop-opacity="0"/>
</linearGradient>
<linearGradient id="nidsBladeStroke1" x1="0%" y1="0%" x2="100%" y2="0%">
<stop offset="0%" stop-color="#22d3ee" stop-opacity="0.1"/>
<stop offset="55%" stop-color="#22d3ee" stop-opacity="0.9"/>
<stop offset="100%" stop-color="#67e8f9" stop-opacity="0.45"/>
</linearGradient>
</defs>
<line x1="0" y1="130" x2="260" y2="130" stroke="rgba(34,211,238,0.16)" stroke-width="1" stroke-dasharray="3 5"/>
<path d="M0 138 C45 138, 60 88, 108 92 C148 95, 165 148, 210 112 C230 96, 245 104, 260 100 L260 210 L0 210 Z" fill="url(#nidsBladeWaveFill1)"/>
<path d="M0 132 C38 132, 65 108, 102 108 C126 108, 136 52, 154 52 C172 52, 180 156, 198 134 C216 112, 232 126, 260 120" fill="none" stroke="url(#nidsBladeStroke1)" stroke-width="2.2" stroke-linecap="round"/>
<path d="M0 144 C48 142, 82 122, 122 122 C142 122, 152 80, 168 80 C184 80, 194 148, 215 138 C236 128, 248 132, 260 130" fill="none" stroke="#67e8f9" stroke-width="1.2" stroke-opacity="0.45"/>
<circle class="nids-pulse-ring" cx="154" cy="52" r="9" fill="none" stroke="#22d3ee" stroke-width="1.6"/>
<circle cx="154" cy="52" r="3.8" fill="#67e8f9"/>
</svg>
</div>
<div class="nids-blade-copy">
<div class="nids-blade-tag"><span class="nids-blade-tag-dot"></span>01 &middot; LIVE</div>
<div class="nids-blade-heading">Live SOC Monitor</div>
<p class="nids-blade-desc">Real-time traffic classification and live threat probability tracking.</p>
</div>
<div class="nids-blade-chip-row">
<span class="nids-blade-chip">REAL-TIME STREAM</span>
</div>
</div>
</div>
<div class="nids-blade nids-b2" tabindex="0">
<div class="nids-blade-collapsed">
<span class="nids-blade-num-sm">02</span>
<span class="nids-blade-icon-orb">
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>
</span>
<div class="nids-blade-stage-stack">
<span class="nids-blade-stage-bar"></span>
<span class="nids-blade-stage-label">BATCH</span>
</div>
</div>
<div class="nids-blade-expanded">
<span class="nids-blade-watermark">02</span>
<div class="nids-blade-art">
<svg viewBox="0 0 260 210" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs>
<linearGradient id="nidsBladeSheet2" x1="0%" y1="0%" x2="100%" y2="100%">
<stop offset="0%" stop-color="#3b82f6" stop-opacity="0.28"/>
<stop offset="100%" stop-color="#1d4ed8" stop-opacity="0.06"/>
</linearGradient>
<linearGradient id="nidsScanGrad2" x1="0%" y1="0%" x2="100%" y2="0%">
<stop offset="0%" stop-color="#60a5fa" stop-opacity="0"/>
<stop offset="50%" stop-color="#93c5fd" stop-opacity="0.48"/>
<stop offset="100%" stop-color="#60a5fa" stop-opacity="0"/>
</linearGradient>
<clipPath id="nidsSheetClip2">
<polygon points="60,64 202,88 182,194 40,170"/>
</clipPath>
</defs>
<polygon points="95,38 232,62 212,174 75,150" fill="rgba(59,130,246,0.06)" stroke="rgba(96,165,250,0.22)" stroke-width="1"/>
<polygon points="78,50 218,74 198,184 58,160" fill="rgba(37,99,235,0.10)" stroke="rgba(96,165,250,0.34)" stroke-width="1.1"/>
<polygon points="60,64 202,88 182,194 40,170" fill="url(#nidsBladeSheet2)" stroke="rgba(147,197,253,0.52)" stroke-width="1.3"/>
<g stroke="#93c5fd" stroke-width="2.2" stroke-linecap="round" stroke-opacity="0.55">
<line x1="76" y1="90" x2="176" y2="107"/>
<line x1="72" y1="110" x2="156" y2="124" stroke-opacity="0.38"/>
<line x1="68" y1="130" x2="172" y2="148"/>
<line x1="64" y1="150" x2="138" y2="163" stroke-opacity="0.32"/>
</g>
<g clip-path="url(#nidsSheetClip2)">
<g transform="skewX(-12)">
<rect class="nids-scan-bar" x="0" y="30" width="44" height="190" fill="url(#nidsScanGrad2)"/>
</g>
</g>
</svg>
</div>
<div class="nids-blade-copy">
<div class="nids-blade-tag"><span class="nids-blade-tag-dot"></span>02 &middot; BATCH</div>
<div class="nids-blade-heading">CSV Batch Analyzer</div>
<p class="nids-blade-desc">Scan multi-row flow captures against the 69-feature Random Forest model.</p>
</div>
<div class="nids-blade-chip-row">
<span class="nids-blade-chip">69 FLOW FEATURES</span>
</div>
</div>
</div>
<div class="nids-blade nids-b3" tabindex="0">
<div class="nids-blade-collapsed">
<span class="nids-blade-num-sm">03</span>
<span class="nids-blade-icon-orb">
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#fb7185" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/></svg>
</span>
<div class="nids-blade-stage-stack">
<span class="nids-blade-stage-bar"></span>
<span class="nids-blade-stage-label">SIMULATE</span>
</div>
</div>
<div class="nids-blade-expanded">
<span class="nids-blade-watermark">03</span>
<div class="nids-blade-art">
<svg viewBox="0 0 260 210" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs>
<radialGradient id="nidsBladeSonar3" cx="50%" cy="50%" r="50%">
<stop offset="0%" stop-color="#fb7185" stop-opacity="0.22"/>
<stop offset="70%" stop-color="#fb7185" stop-opacity="0.06"/>
<stop offset="100%" stop-color="#fb7185" stop-opacity="0"/>
</radialGradient>
<linearGradient id="nidsBladeSweep3" x1="0%" y1="0%" x2="100%" y2="100%">
<stop offset="0%" stop-color="#fb7185" stop-opacity="0.44"/>
<stop offset="100%" stop-color="#fb7185" stop-opacity="0"/>
</linearGradient>
</defs>
<circle cx="152" cy="108" r="92" fill="url(#nidsBladeSonar3)"/>
<circle cx="152" cy="108" r="24" fill="none" stroke="#fb7185" stroke-opacity="0.42" stroke-width="1.2"/>
<circle cx="152" cy="108" r="48" fill="none" stroke="#fb7185" stroke-opacity="0.30" stroke-width="1"/>
<circle cx="152" cy="108" r="72" fill="none" stroke="#fb7185" stroke-opacity="0.18" stroke-width="1"/>
<circle cx="152" cy="108" r="96" fill="none" stroke="#fb7185" stroke-opacity="0.10" stroke-width="1"/>
<line x1="56" y1="108" x2="248" y2="108" stroke="#fb7185" stroke-opacity="0.14" stroke-dasharray="3 5"/>
<line x1="152" y1="12" x2="152" y2="204" stroke="#fb7185" stroke-opacity="0.14" stroke-dasharray="3 5"/>
<g class="nids-sonar-rotor">
<path d="M152 108 L152 18 A90 90 0 0 1 224 54 Z" fill="url(#nidsBladeSweep3)"/>
<line x1="152" y1="108" x2="224" y2="54" stroke="#fda4af" stroke-width="1.4" stroke-opacity="0.8"/>
</g>
<circle cx="152" cy="108" r="3.5" fill="#fda4af"/>
<circle class="nids-pulse-ring" cx="184" cy="76" r="5" fill="none" stroke="#fb7185" stroke-width="1.3"/>
<circle cx="184" cy="76" r="2.5" fill="#fecdd3"/>
<circle cx="124" cy="140" r="2.2" fill="#fda4af" fill-opacity="0.8"/>
</svg>
</div>
<div class="nids-blade-copy">
<div class="nids-blade-tag"><span class="nids-blade-tag-dot"></span>03 &middot; SIMULATE</div>
<div class="nids-blade-heading">Attack Simulator</div>
<p class="nids-blade-desc">Safely fire controlled attack bursts to validate detection before deployment.</p>
</div>
<div class="nids-blade-chip-row">
<span class="nids-blade-chip">4 ATTACK VECTORS</span>
</div>
</div>
</div>
<div class="nids-blade nids-b4" tabindex="0">
<div class="nids-blade-collapsed">
<span class="nids-blade-num-sm">04</span>
<span class="nids-blade-icon-orb">
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
</span>
<div class="nids-blade-stage-stack">
<span class="nids-blade-stage-bar"></span>
<span class="nids-blade-stage-label">RESPOND</span>
</div>
</div>
<div class="nids-blade-expanded">
<span class="nids-blade-watermark">04</span>
<div class="nids-blade-art">
<svg viewBox="0 0 260 210" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs>
<linearGradient id="nidsBladeArc4" x1="0%" y1="100%" x2="100%" y2="0%">
<stop offset="0%" stop-color="#10b981" stop-opacity="0.18"/>
<stop offset="60%" stop-color="#34d399" stop-opacity="0.88"/>
<stop offset="100%" stop-color="#6ee7b7" stop-opacity="0.45"/>
</linearGradient>
</defs>
<path d="M72 196 C88 118, 148 64, 240 48" fill="none" stroke="rgba(16,185,129,0.16)" stroke-width="10" stroke-linecap="round"/>
<path d="M104 198 C116 134, 166 88, 246 76" fill="none" stroke="rgba(16,185,129,0.28)" stroke-width="7" stroke-linecap="round"/>
<path class="nids-arc-glow" d="M136 200 C145 150, 184 114, 250 104" fill="none" stroke="rgba(52,211,153,0.52)" stroke-width="4" stroke-linecap="round"/>
<path d="M168 202 C175 166, 202 140, 254 134" fill="none" stroke="url(#nidsBladeArc4)" stroke-width="2.4" stroke-linecap="round"/>
<circle class="nids-pulse-ring" cx="192" cy="126" r="7" fill="none" stroke="#34d399" stroke-width="1.3"/>
<circle cx="192" cy="126" r="3.2" fill="#6ee7b7"/>
<polyline points="204 166 212 174 228 156" fill="none" stroke="#6ee7b7" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" stroke-opacity="0.72"/>
</svg>
</div>
<div class="nids-blade-copy">
<div class="nids-blade-tag"><span class="nids-blade-tag-dot"></span>04 &middot; RESPOND</div>
<div class="nids-blade-heading">Reports &amp; Firewall</div>
<p class="nids-blade-desc">Filter incident logs, export CSV reports, and block malicious IPs or alert IDs.</p>
</div>
<div class="nids-blade-chip-row">
<span class="nids-blade-chip">ACTIVE MITIGATION</span>
</div>
</div>
</div>
</div>
</div>""",
        unsafe_allow_html=True,
    )

    # 4. TECHNICAL HIGHLIGHTS (Compact 4-Column KPI Strip)
    st.markdown(
        """<div class="kpi-micro-label">AI ENGINE METRICS</div>
<div class="kpi-strip">
<div class="kpi-cell">
<span class="kpi-icon-inline">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>
</span>
<div class="kpi-text">
<span class="kpi-val">99.82%</span>
<span class="kpi-sub">Test Accuracy</span>
</div>
</div>
<div class="kpi-cell">
<span class="kpi-icon-inline">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><line x1="8" y1="7.5" x2="11" y2="16"/><line x1="16" y1="7.5" x2="13" y2="16"/><line x1="8.5" y1="6" x2="15.5" y2="6"/></svg>
</span>
<div class="kpi-text">
<span class="kpi-val">69</span>
<span class="kpi-sub">Flow Features</span>
</div>
</div>
<div class="kpi-cell">
<span class="kpi-icon-inline">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
</span>
<div class="kpi-text">
<span class="kpi-val">15</span>
<span class="kpi-sub">Traffic Classes</span>
</div>
</div>
<div class="kpi-cell">
<span class="kpi-icon-inline">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="5" r="2.5"/><circle cx="6" cy="19" r="2.5"/><circle cx="18" cy="19" r="2.5"/><line x1="11" y1="7.2" x2="7" y2="16.8"/><line x1="13" y1="7.2" x2="17" y2="16.8"/></svg>
</span>
<div class="kpi-text">
<span class="kpi-val algo">Random Forest</span>
<span class="kpi-sub">ML Model</span>
</div>
</div>
</div>""",
        unsafe_allow_html=True,
    )

    # 5. PROFESSIONAL FOOTER
    st.markdown(
        f"""<footer class="saas-footer">
<div class="footer-acc-grid">
<details class="footer-acc-box" name="footer-acc">
<summary class="footer-acc-summary">
<span class="footer-acc-title-wrap">
<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
<span>ABOUT US</span>
</span>
<svg class="footer-acc-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
</summary>
<div class="footer-acc-list">
<span class="footer-acc-item">Our Project</span>
<span class="footer-acc-item">Technology Stack</span>
<span class="footer-acc-item">How It Works</span>
<span class="footer-acc-item">Our Mission</span>
</div>
</details>
<details class="footer-acc-box" name="footer-acc">
<summary class="footer-acc-summary">
<span class="footer-acc-title-wrap">
<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
<span>SERVICES</span>
</span>
<svg class="footer-acc-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
</summary>
<div class="footer-acc-list">
<span class="footer-acc-item">Threat Monitoring</span>
<span class="footer-acc-item">AI-Based Detection</span>
<span class="footer-acc-item">Attack Simulation</span>
<span class="footer-acc-item">Threat Reports</span>
</div>
</details>
<details class="footer-acc-box" name="footer-acc">
<summary class="footer-acc-summary">
<span class="footer-acc-title-wrap">
<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
<span>QUICK LINKS</span>
</span>
<svg class="footer-acc-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
</summary>
<div class="footer-acc-list">
<a class="footer-acc-link" href="#">Home</a>
<span class="footer-acc-item">Technical Highlights</span>
<a class="footer-acc-link" href="#core-capabilities">Core Capabilities</a>
<span class="footer-acc-item">Help &amp; Support</span>
</div>
</details>
<details class="footer-acc-box" name="footer-acc">
<summary class="footer-acc-summary">
<span class="footer-acc-title-wrap">
<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
<span>FOLLOW US</span>
</span>
<svg class="footer-acc-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
</summary>
<div class="footer-acc-list">
<span class="footer-acc-item">GitHub</span>
<span class="footer-acc-item">LinkedIn</span>
<span class="footer-acc-item">Instagram</span>
<span class="footer-acc-item">Email</span>
</div>
</details>
</div>
<div class="footer-strip">
<div class="footer-strip-left">
<span class="footer-brand">NETWORK INTRUSION DETECTION</span>
<span class="footer-version">{PROJECT_VERSION}</span>
</div>
<span class="footer-copy">&copy; 2026 NETWORK INTRUSION DETECTION. All rights reserved.</span>
</div>
</footer>""",
        unsafe_allow_html=True,
    )

    st.stop()