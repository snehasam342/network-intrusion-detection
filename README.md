\# AI-Based Network Intrusion Detection and Real-Time Alert System



A modular, machine-learning-powered Network Intrusion Detection System (NIDS) built to classify network traffic flows, detect cyberattacks, and generate real-time security alerts.



\## Project Structure

\- `data/` — Local storage for CIC-IDS2017 CSV datasets (ignored by Git).

\- `notebooks/` — Exploratory data analysis notebooks.

\- `src/data/` — Dataset loading and schema verification modules.

\- `src/preprocessing/` — Data cleaning, missing/infinite value handling, encoding, and scaling.

\- `src/models/` — Machine learning model training and evaluation.

\- `src/detection/` — Real-time traffic inspection and intrusion inference engine.

\- `src/api/` — Backend API service for alert dispatch.

\- `dashboard/` — Frontend monitoring interface.

\- `configs/` — Configuration files for paths and parameters.

\- `tests/` — Automated unit tests.



\## Dataset

This project uses the \*\*CIC-IDS2017\*\* benchmark dataset created by the Canadian Institute for Cybersecurity (CIC), containing labeled network flow records across benign traffic and 14 attack categories.



\## Setup (Windows)

```powershell

python -m venv venv

.\\venv\\Scripts\\Activate.ps1

pip install -r requirements.txt

