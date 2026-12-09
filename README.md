# AI-Based Network Intrusion Detection & Real-Time Alert System

End-to-end machine learning intrusion detection system built on CIC-IDS2017 network flow telemetry, featuring a tuned Random Forest classifier (`99.82%` test accuracy), a FastAPI REST inference and alerting backend, and a real-time Streamlit Security Operations Center (SOC) dashboard.

## Project Architecture

- `src/preprocessing/` — Feature cleaning, infinity/NaN imputation, and schema alignment (`69` network flow features).
- `src/models/` — Baseline and tuned Random Forest classifier training and evaluation.
- `src/detection/` — Real-time inference engine with risk tiering (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and JSONL alert logging.
- `src/api/` — FastAPI REST service (`/health`, `/sample-request`, `/predict`, `/model-info`, `/alerts`).
- `dashboard/` — Streamlit SOC dashboard connected to the FastAPI backend.
- `configs/settings.yaml` — Centralized configuration with environment variable overrides.
- `src/utils/logger.py` — Structured console and rotating file logger (`logs/system.log`).
- `tests/` — Automated unit and end-to-end integration tests (`pytest`).

## Quick Start (Local Windows / Linux / macOS)

1. **Clone & enter the repository**
   ```bash
   git clone <your-repo-url>
   cd network-intrusion-detection