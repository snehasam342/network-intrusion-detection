from __future__ import annotations

import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st


def apply_plotly_cyberpunk_theme() -> None:
    """Register and activate a global neon cyberpunk Plotly template."""
    if "cyberpunk" not in pio.templates:
        cyber_template = go.layout.Template(
            layout=go.Layout(
                paper_bgcolor="rgba(8, 13, 30, 0.0)",
                plot_bgcolor="rgba(8, 13, 30, 0.45)",
                font=dict(
                    family="Rajdhani, sans-serif",
                    color="#d8ecff",
                    size=13,
                ),
                title=dict(
                    font=dict(
                        family="Orbitron, sans-serif",
                        color="#00f3ff",
                        size=16,
                    )
                ),
                colorway=[
                    "#00f3ff",
                    "#ff007f",
                    "#00ff9d",
                    "#bc13fe",
                    "#facc15",
                    "#ff5e3a",
                ],
                xaxis=dict(
                    gridcolor="rgba(0, 243, 255, 0.10)",
                    zerolinecolor="rgba(0, 243, 255, 0.25)",
                    linecolor="rgba(0, 243, 255, 0.25)",
                ),
                yaxis=dict(
                    gridcolor="rgba(0, 243, 255, 0.10)",
                    zerolinecolor="rgba(0, 243, 255, 0.25)",
                    linecolor="rgba(0, 243, 255, 0.25)",
                ),
                legend=dict(
                    bgcolor="rgba(5, 8, 20, 0.65)",
                    bordercolor="rgba(0, 243, 255, 0.22)",
                    borderwidth=1,
                ),
                hoverlabel=dict(
                    bgcolor="#091128",
                    bordercolor="#00f3ff",
                    font=dict(family="JetBrains Mono, monospace", color="#e2f1ff"),
                ),
            )
        )
        pio.templates["cyberpunk"] = cyber_template
    pio.templates.default = "cyberpunk"


def apply_cyberpunk_theme() -> None:
    """Inject global futuristic neon cyberpunk fonts, styles, and smooth page transitions."""
    apply_plotly_cyberpunk_theme()

    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Orbitron:wght@500;700;800;900&family=Rajdhani:wght@400;500;600;700&display=swap');

        :root {
            --cyber-bg: #050814;
            --cyber-surface: rgba(11, 17, 38, 0.78);
            --cyber-surface-strong: rgba(13, 21, 46, 0.92);
            --neon-cyan: #00f3ff;
            --neon-magenta: #ff007f;
            --neon-purple: #bc13fe;
            --neon-green: #00ff9d;
            --neon-amber: #ffbe0b;
            --cyber-text: #e2f1ff;
            --cyber-muted: #8aa4c8;
            --cyber-border: rgba(0, 243, 255, 0.25);
        }

        /* Base App Background with Subtle Cyber Grid & Ambient Glow */
        .stApp {
            background-color: var(--cyber-bg) !important;
            background-image:
                radial-gradient(circle at 12% 18%, rgba(0, 243, 255, 0.11) 0%, transparent 38%),
                radial-gradient(circle at 88% 12%, rgba(255, 0, 127, 0.10) 0%, transparent 36%),
                radial-gradient(circle at 50% 88%, rgba(188, 19, 254, 0.08) 0%, transparent 45%),
                linear-gradient(rgba(0, 243, 255, 0.035) 1px, transparent 1px),
                linear-gradient(90deg, rgba(0, 243, 255, 0.035) 1px, transparent 1px) !important;
            background-size: 100% 100%, 100% 100%, 100% 100%, 44px 44px, 44px 44px !important;
            color: var(--cyber-text) !important;
            font-family: 'Rajdhani', sans-serif !important;
        }

        /* Smooth Page Transition Animation */
        @keyframes cyberPageEnter {
            0% {
                opacity: 0;
                transform: translateY(14px) scale(0.992);
                filter: blur(3px);
            }
            100% {
                opacity: 1;
                transform: translateY(0) scale(1);
                filter: blur(0);
            }
        }

        .main .block-container {
            animation: cyberPageEnter 0.45s cubic-bezier(0.22, 1, 0.36, 1) forwards;
        }

        /* Futuristic Typography */
        html, body, [class*="css"], p, li, label, .stMarkdown {
            font-family: 'Rajdhani', sans-serif;
            color: var(--cyber-text);
        }

        h1, h2, h3, .stSubheader {
            font-family: 'Orbitron', sans-serif !important;
            letter-spacing: 0.04em !important;
        }

        h1 {
            background: linear-gradient(90deg, #ffffff 0%, #00f3ff 55%, #ff007f 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            text-shadow: 0 0 24px rgba(0, 243, 255, 0.18);
            font-weight: 800 !important;
        }

        h2, h3 {
            color: #dff7ff !important;
        }

        code, pre, [data-testid="stCode"] {
            font-family: 'JetBrains Mono', monospace !important;
        }

        /* Sidebar Styling */
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, rgba(7, 11, 28, 0.97) 0%, rgba(11, 16, 38, 0.97) 100%) !important;
            border-right: 1px solid rgba(0, 243, 255, 0.22) !important;
            box-shadow: 4px 0 24px rgba(0, 243, 255, 0.06);
        }

        [data-testid="stSidebar"] h1,
        [data-testid="stSidebar"] h2,
        [data-testid="stSidebar"] h3 {
            font-family: 'Orbitron', sans-serif !important;
            color: var(--neon-cyan) !important;
            -webkit-text-fill-color: var(--neon-cyan) !important;
        }

        /* Glassmorphic Bordered Containers */
        [data-testid="stVerticalBlockBorderWrapper"] {
            background: var(--cyber-surface) !important;
            border: 1px solid rgba(0, 243, 255, 0.24) !important;
            border-radius: 14px !important;
            backdrop-filter: blur(12px);
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.45), inset 0 0 18px rgba(0, 243, 255, 0.04);
            transition: transform 0.28s ease, border-color 0.28s ease, box-shadow 0.28s ease;
        }

        [data-testid="stVerticalBlockBorderWrapper"]:hover {
            border-color: rgba(0, 243, 255, 0.58) !important;
            box-shadow: 0 12px 36px rgba(0, 243, 255, 0.14), inset 0 0 22px rgba(0, 243, 255, 0.07);
        }

        /* Metric KPI Cards */
        [data-testid="stMetric"] {
            background: linear-gradient(145deg, rgba(11, 18, 42, 0.88), rgba(7, 12, 29, 0.92));
            border: 1px solid rgba(0, 243, 255, 0.25);
            border-left: 3px solid var(--neon-cyan);
            border-radius: 12px;
            padding: 0.9rem 1.1rem;
            box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
            transition: transform 0.22s ease, border-color 0.22s ease, box-shadow 0.22s ease;
        }

        [data-testid="stMetric"]:hover {
            transform: translateY(-2px);
            border-color: var(--neon-cyan);
            box-shadow: 0 8px 28px rgba(0, 243, 255, 0.18);
        }

        [data-testid="stMetricLabel"] {
            font-family: 'Orbitron', sans-serif !important;
            font-size: 0.72rem !important;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: var(--cyber-muted) !important;
        }

        [data-testid="stMetricValue"] {
            font-family: 'Orbitron', sans-serif !important;
            color: #ffffff !important;
            text-shadow: 0 0 14px rgba(0, 243, 255, 0.35);
        }

        /* Buttons */
        .stButton > button,
        .stDownloadButton > button,
        div[data-testid="stFormSubmitButton"] > button {
            font-family: 'Orbitron', sans-serif !important;
            font-size: 0.82rem !important;
            font-weight: 700 !important;
            letter-spacing: 0.06em !important;
            text-transform: uppercase;
            border-radius: 8px !important;
            transition: all 0.25s cubic-bezier(0.22, 1, 0.36, 1) !important;
        }

        .stButton > button[kind="primary"],
        .stDownloadButton > button[kind="primary"],
        div[data-testid="stFormSubmitButton"] > button[kind="primary"] {
            background: linear-gradient(90deg, #00c8ff 0%, #0077ff 50%, #ff007f 100%) !important;
            background-size: 200% auto !important;
            border: 1px solid rgba(0, 243, 255, 0.55) !important;
            color: #ffffff !important;
            box-shadow: 0 0 18px rgba(0, 243, 255, 0.28) !important;
        }

        .stButton > button[kind="primary"]:hover,
        .stDownloadButton > button[kind="primary"]:hover,
        div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover {
            background-position: right center !important;
            transform: translateY(-2px);
            box-shadow: 0 0 26px rgba(255, 0, 127, 0.45), 0 0 12px rgba(0, 243, 255, 0.45) !important;
        }

        .stButton > button[kind="secondary"] {
            background: rgba(11, 18, 42, 0.85) !important;
            border: 1px solid rgba(0, 243, 255, 0.35) !important;
            color: var(--neon-cyan) !important;
        }

        .stButton > button[kind="secondary"]:hover {
            background: rgba(0, 243, 255, 0.12) !important;
            border-color: var(--neon-cyan) !important;
            box-shadow: 0 0 16px rgba(0, 243, 255, 0.28) !important;
            transform: translateY(-1px);
        }

        /* Inputs, Selectboxes, Text Areas */
        .stTextInput input,
        .stNumberInput input,
        .stSelectbox div[data-baseweb="select"] > div,
        .stMultiSelect div[data-baseweb="select"] > div {
            background-color: rgba(7, 12, 30, 0.88) !important;
            border: 1px solid rgba(0, 243, 255, 0.28) !important;
            border-radius: 8px !important;
            color: var(--cyber-text) !important;
            font-family: 'Rajdhani', sans-serif !important;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }

        .stTextInput input:focus,
        .stNumberInput input:focus {
            border-color: var(--neon-cyan) !important;
            box-shadow: 0 0 12px rgba(0, 243, 255, 0.28) !important;
        }

        /* Tabs */
        .stTabs [data-baseweb="tab-list"] {
            gap: 8px;
            border-bottom: 1px solid rgba(0, 243, 255, 0.2);
        }

        .stTabs [data-baseweb="tab"] {
            font-family: 'Orbitron', sans-serif !important;
            font-size: 0.8rem !important;
            letter-spacing: 0.05em;
            background: rgba(10, 16, 38, 0.65);
            border: 1px solid rgba(0, 243, 255, 0.18);
            border-radius: 8px 8px 0 0;
            color: var(--cyber-muted);
            padding: 0.55rem 1.1rem;
        }

        .stTabs [aria-selected="true"] {
            background: linear-gradient(180deg, rgba(0, 243, 255, 0.18), rgba(10, 16, 38, 0.9)) !important;
            border-color: var(--neon-cyan) !important;
            color: #ffffff !important;
            box-shadow: 0 -2px 14px rgba(0, 243, 255, 0.2);
        }

        /* Expanders, DataFrames, Alerts */
        [data-testid="stExpander"] {
            background: rgba(10, 16, 38, 0.72) !important;
            border: 1px solid rgba(0, 243, 255, 0.22) !important;
            border-radius: 12px !important;
        }

        [data-testid="stDataFrame"] {
            border: 1px solid rgba(0, 243, 255, 0.22) !important;
            border-radius: 10px !important;
            overflow: hidden;
        }

        [data-testid="stFileUploader"] section {
            background: rgba(9, 15, 36, 0.78) !important;
            border: 1px dashed rgba(0, 243, 255, 0.45) !important;
            border-radius: 12px !important;
        }

        hr {
            border-color: rgba(0, 243, 255, 0.18) !important;
        }

        /* Custom Scrollbar */
        ::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }
        ::-webkit-scrollbar-track {
            background: #040712;
        }
        ::-webkit-scrollbar-thumb {
            background: linear-gradient(180deg, #00f3ff, #ff007f);
            border-radius: 999px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
