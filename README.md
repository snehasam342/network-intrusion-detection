# AI-Based Network Intrusion Detection & Real-Time Alert System

An end-to-end machine learning cybersecurity application that classifies network flow telemetry into benign traffic or specific intrusion categories, assigns operational risk tiers, logs structured security alerts, and visualizes live threat activity in a Security Operations Center (SOC) dashboard.

---

## Problem Statement

Modern enterprise networks generate high-volume flow telemetry where manual rule-based signatures struggle to detect multi-vector attacks such as Distributed Denial of Service (DDoS), brute-force credential attacks, port scans, and botnet activity without overwhelming analysts with false positives. This system automates flow-level intrusion classification, quantifies prediction confidence into actionable risk levels, and exposes low-latency REST endpoints alongside an analyst-ready monitoring interface.

---

## Key Features

- **Deterministic 69-Feature Preprocessing Pipeline:** Cleans infinite and missing values, aligns incoming JSON payloads to the exact training schema, and rejects malformed requests with structured validation errors.
- **Tuned Multi-Class Intrusion Classifier:** Random Forest model trained on CIC-IDS2017 achieving **99.82% test accuracy** and **99.50% binary attack recall**.
- **Risk-Tiered Detection Engine:** Maps model predictions and confidence scores into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` security tiers with persistent JSONL alert logging.
- **Production-Style FastAPI Backend:** Exposes `/health`, `/model-info`, `/sample-request`, `/predict`, and `/alerts` with Pydantic schema validation and rotating file logging (`logs/system.log`).
- **Interactive Streamlit SOC Dashboard:** Streams simulated network flows to the API in real time, displays threat probability timelines, filters alerts by severity, and surfaces model evaluation metrics.
- **Tested & Containerized:** Backed by an automated `pytest` unit/integration suite and multi-service `Docker Compose` configuration.

---

## System Architecture

```text
                 ┌───────────────┐
                 │ Network Data  │
                 └───────┬───────┘
                         ↓
                ┌─────────────────┐
                │ Preprocessing   │  (69-feature schema alignment & imputation)
                └───────┬─────────┘
                        ↓
                ┌─────────────────┐
                │ ML Model        │  (Tuned Random Forest Classifier)
                └───────┬─────────┘
                        ↓
              ┌────────────────────┐
              │ Detection Engine   │  (Risk escalation: LOW/MEDIUM/HIGH/CRITICAL)
              └───────┬────────────┘
                      ↓
                ┌─────────────┐
                │ FastAPI     │  (REST endpoints + Pydantic validation)
                └──────┬──────┘
                       ↓
              ┌─────────────────┐
              │ Alerts / Data   │  (JSONL alert store + system.log)
              └───────┬─────────┘
                      ↓
             ┌──────────────────┐
             │ Streamlit        │  (Real-time SOC monitoring UI)
             │ Dashboard        │
             └──────────────────┘
```

### Repository Structure

```text
network-intrusion-detection/
├── artifacts/               # Saved evaluation reports, feature metadata, and model artifacts
├── configs/
│   └── settings.yaml        # Centralized API, artifact, and logging configuration
├── dashboard/
│   └── app.py               # Streamlit Security Operations Center (SOC) dashboard
├── docs/
│   └── screenshots/         # Dashboard, API, and model result screenshots
├── notebooks/
│   ├── 01_eda.ipynb         # Exploratory Data Analysis on CIC-IDS2017
│   └── 02_error_analysis.ipynb # Misclassification & confusion matrix analysis
├── src/
│   ├── api/main.py          # FastAPI REST service
│   ├── detection/detector.py # Real-time inference & risk escalation engine
│   ├── models/              # Baseline and tuned Random Forest training scripts
│   ├── preprocessing/       # Data cleaning and feature alignment pipeline
│   ├── utils/logger.py      # Console and rotating file logger
│   └── config.py            # YAML + environment variable configuration loader
├── tests/
│   └── test_system.py       # Automated unit and end-to-end integration tests
├── Dockerfile               # Container image definition
├── docker-compose.yml       # Multi-container API + Dashboard orchestration
├── pyproject.toml           # Pytest configuration
└── requirements.txt         # Pinned Python dependencies
```

---

## Dataset & Preprocessing

- **Dataset:** CIC-IDS2017 network intrusion benchmark dataset containing labeled benign traffic and multi-class cyberattacks (`DDoS`, `DoS Hulk`, `DoS GoldenEye`, `DoS slowloris`, `DoS Slowhttptest`, `PortScan`, `FTP-Patator`, `SSH-Patator`, `Bot`, `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - Sql Injection`, `Infiltration`, `Heartbleed`).
- **Preprocessing (`src/preprocessing/`):**
  - Strips column whitespace and removes non-predictive identifiers/constant columns.
  - Replaces `inf` / `-inf` flow rate artifacts with `NaN` and applies median imputation.
  - Enforces strict 69-feature ordering at inference time so API payloads match training distributions exactly.

---

## Machine Learning Models & Evaluation

Baseline models (Logistic Regression, Decision Tree, and untuned Random Forest) were benchmarked against a hyperparameter-tuned Random Forest classifier on held-out CIC-IDS2017 test flows:

| Metric | Tuned Random Forest Result |
| :--- | :---: |
| **Test Accuracy** | **99.82%** |
| **Weighted F1-Score** | **99.81%** |
| **Binary Attack Precision** | **99.64%** |
| **Binary Attack Recall** | **99.50%** |

- **Error Analysis (`artifacts/error_analysis_report.md`):** Most residual errors occur between closely related HTTP volumetric or brute-force sub-classes (e.g., `Web Attack - Brute Force` vs. `Web Attack - XSS`), while high-impact attacks such as `DDoS` and `FTP-Patator` achieve near-100% precision and recall.

---

## Real-Time Detection, FastAPI & SOC Dashboard

- **Detection Engine (`src/detection/detector.py`):** Wraps preprocessing and model inference, measures per-flow latency, assigns severity (`LOW` for benign; `MEDIUM`, `HIGH`, or `CRITICAL` for malicious flows based on attack class and confidence), and persists alerts to `artifacts/alerts_log.jsonl`.
- **FastAPI Endpoints (`src/api/main.py`):**
  - `GET /health` — Verifies model and preprocessing pipeline readiness.
  - `GET /model-info` — Returns supported classes, 69 feature names, risk rules, and evaluation metrics.
  - `GET /sample-request` — Generates a valid 69-feature sample payload for testing.
  - `POST /predict` — Classifies a network flow and returns prediction, probability, risk tier, and alert metadata.
  - `GET /alerts` — Retrieves recent logged intrusion alerts.
- **SOC Dashboard (`dashboard/app.py`):** Connects to FastAPI via `API_BASE_URL` (default `http://127.0.0.1:8000`) to stream single or batched flows, visualize benign vs. malicious ratios, and filter alerts by risk level.

---

## Installation & How to Run

### Option 1: Local Setup (Windows / Linux / macOS)

1. **Clone the repository**
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/network-intrusion-detection.git
   cd network-intrusion-detection
   ```

2. **Create a virtual environment and install dependencies**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. **Run the automated test suite**
   ```powershell
   pytest -v
   ```

4. **Start the FastAPI backend (Terminal 1)**
   ```powershell
   uvicorn src.api.main:app --reload
   ```
   Swagger API docs: `http://127.0.0.1:8000/docs`

5. **Start the Streamlit SOC dashboard (Terminal 2)**
   ```powershell
   streamlit run dashboard/app.py
   ```
   Dashboard UI: `http://localhost:8501`

### Option 2: Run with Docker Compose

```bash
docker compose up --build
```
- FastAPI Swagger UI: `http://127.0.0.1:8000/docs`
- Streamlit SOC Dashboard: `http://localhost:8501`

---

## Example API Output (`POST /predict`)

```json
{
  "prediction": "Malicious",
  "detected_class": "DDoS",
  "confidence": 1.0,
  "malicious_probability": 1.0,
  "risk": "CRITICAL",
  "latency_ms": 18.42,
  "alert": {
    "alert_id": "ALERT-3F926566",
    "timestamp": "2026-12-08T16:29:25.770151+00:00",
    "risk": "CRITICAL",
    "detected_class": "DDoS",
    "confidence": 1.0,
    "destination_port": 80,
    "source": "simulated-cicids2017-stream",
    "message": "Suspicious traffic classified as DDoS (CRITICAL risk)"
  }
}
```

---

## Screenshots

| SOC Dashboard Overview | Live Alerts & Model Metrics |
| :---: | :---: |
| ![SOC Dashboard Overview](docs/screenshots/dashboard_overview.png) | ![Model Results and Alerts](docs/screenshots/model_results.png) |

| FastAPI Swagger Prediction Endpoint |
| :---: |
| ![FastAPI Response](docs/screenshots/api_response.png) |

---

## Limitations

- **Flow-Level Telemetry Only:** Inference operates on pre-extracted 69-feature network flow records rather than live raw-socket packet capture from a network interface card (NIC).
- **Offline Dataset Distribution:** Trained on CIC-IDS2017; production deployment on a live corporate network would require periodic retraining on local traffic baselines to prevent concept drift.
- **Simulated Traffic Replay:** The dashboard simulates real-time traffic by streaming sampled flow payloads to the REST API rather than ingesting live NetFlow/IPFIX streams.

---

## Future Improvements

- Integrate a live packet-to-flow feature extractor (e.g., CICFlowMeter or Zeek) to ingest real-time interface traffic.
- Add SHAP/feature-attribution explanations per alert in the SOC dashboard so analysts can inspect which flow features triggered a high-risk classification.
- Configure GitHub Actions CI to automatically execute `pytest -v` on every pull request.