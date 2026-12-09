"""Centralized configuration and environment variable loader."""

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT_DIR / "configs" / "settings.yaml"


def _load_yaml_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    if not config_path.exists():
        return {}
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


@dataclass(frozen=True)
class Settings:
    project_name: str
    version: str
    api_host: str
    api_port: int
    api_base_url: str
    model_path: Path
    pipeline_path: Path
    label_encoder_path: Path
    feature_metadata_path: Path
    alerts_log_path: Path
    log_level: str
    log_dir: Path
    log_file: str


def get_settings(config_path: Path = DEFAULT_CONFIG_PATH) -> Settings:
    """Resolve settings from configs/settings.yaml with environment variable overrides."""
    raw = _load_yaml_config(config_path)
    proj = raw.get("project", {})
    api = raw.get("api", {})
    art = raw.get("artifacts", {})
    log = raw.get("logging", {})

    return Settings(
        project_name=proj.get("name", "AI-Based Network Intrusion Detection System"),
        version=proj.get("version", "1.0.0"),
        api_host=os.getenv("API_HOST", api.get("host", "0.0.0.0")),
        api_port=int(os.getenv("API_PORT", api.get("port", 8000))),
        api_base_url=os.getenv("API_BASE_URL", api.get("base_url", "http://127.0.0.1:8000")),
        model_path=ROOT_DIR / os.getenv("MODEL_PATH", art.get("model_path", "artifacts/final_candidate_model.joblib")),
        pipeline_path=ROOT_DIR / os.getenv("PIPELINE_PATH", art.get("pipeline_path", "artifacts/preprocessing_pipeline.joblib")),
        label_encoder_path=ROOT_DIR / art.get("label_encoder_path", "artifacts/label_encoder.joblib"),
        feature_metadata_path=ROOT_DIR / art.get("feature_metadata_path", "artifacts/feature_metadata.json"),
        alerts_log_path=ROOT_DIR / os.getenv("ALERTS_LOG_PATH", art.get("alerts_log_path", "artifacts/alerts_log.jsonl")),
        log_level=os.getenv("LOG_LEVEL", log.get("level", "INFO")).upper(),
        log_dir=ROOT_DIR / log.get("log_dir", "logs"),
        log_file=log.get("log_file", "system.log"),
    )