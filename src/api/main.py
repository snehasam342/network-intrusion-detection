from contextlib import asynccontextmanager
from datetime import datetime, timezone
import ipaddress
import json
import math
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
import pandas as pd
from pydantic import BaseModel, Field, field_validator

from src.detection.detector import (
    ALERTS_LOG_PATH,
    METADATA_PATH,
    MODEL_PATH,
    PIPELINE_PATH,
    RealTimeDetectionEngine,
)

COMPARISON_PATH = Path("artifacts") / "model_improvement_comparison.json"
DATA_DIR = Path("data")


def _load_sample_attack_features(selected_features: list[str]) -> dict[str, float]:
    """Load one real attack record from CIC-IDS2017 CSVs to pre-fill Swagger UI examples."""
    try:
        for csv_path in sorted(DATA_DIR.rglob("*.csv")):
            chunk = pd.read_csv(csv_path, nrows=10_000, low_memory=False)
            chunk.columns = [str(c).strip() for c in chunk.columns]
            if "Label" in chunk.columns:
                attacks = chunk[chunk["Label"] != "BENIGN"]
                if not attacks.empty and all(f in attacks.columns for f in selected_features):
                    row = attacks.iloc[0]
                    sample: dict[str, float] = {}
                    for feat in selected_features:
                        val = pd.to_numeric(row[feat], errors="coerce")
                        sample[feat] = 0.0 if pd.isna(val) or math.isinf(float(val)) else round(float(val), 4)
                    return sample
    except Exception:
        pass
    return {feat: 0.0 for feat in selected_features}


class TrafficFlowRequest(BaseModel):
    """Incoming JSON payload representing a single network traffic flow record."""

    features: dict[str, float | int] = Field(
        ...,
        description="Dictionary mapping CIC-IDS2017 flow feature names to numeric values.",
    )
    source: str = Field(
        default="api-client",
        min_length=1,
        max_length=100,
        description="Identifier for the traffic source or client.",
    )
    log_alert: bool = Field(
        default=True,
        description="Whether to record generated alerts in artifacts/alerts_log.jsonl.",
    )
    source_ip: str | None = Field(
        default=None,
        max_length=45,
        description="Optional source IPv4/IPv6 address associated with the traffic flow.",
    )

    @field_validator("features")
    @classmethod
    def validate_features_not_empty_or_nan(cls, value: dict[str, float | int]) -> dict[str, float | int]:
        if not value:
            raise ValueError("'features' dictionary cannot be empty.")
        cleaned: dict[str, float | int] = {}
        for key, raw_val in value.items():
            clean_key = str(key).strip()
            if not clean_key:
                raise ValueError("Feature names must be non-empty strings.")
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise ValueError(f"Feature '{clean_key}' must be numeric.")
            if math.isnan(float(raw_val)) or math.isinf(float(raw_val)):
                raise ValueError(f"Feature '{clean_key}' cannot be NaN or Infinity.")
            cleaned[clean_key] = raw_val
        return cleaned


class AlertDetail(BaseModel):
    alert_id: str
    timestamp: str
    source: str
    source_ip: str | None = None
    prediction: str
    detected_class: str
    confidence: float | None
    risk: str
    destination_port: int | None
    message: str


class PredictionResponse(BaseModel):
    prediction: str = Field(..., examples=["Malicious"])
    confidence: float | None = Field(..., examples=[0.98])
    risk: str = Field(..., examples=["CRITICAL"])
    detected_class: str = Field(..., examples=["DDoS"])
    malicious_probability: float | None = Field(..., examples=[0.98])
    latency_ms: float = Field(..., examples=[42.5])
    alert: AlertDetail | None = None


class HealthResponse(BaseModel):
    status: str
    service: str
    model_loaded: bool
    pipeline_loaded: bool
    expected_feature_count: int
    timestamp: str


class ModelInfoResponse(BaseModel):
    model_name: str
    model_artifact: str
    pipeline_artifact: str
    supported_classes: list[str]
    expected_feature_count: int
    selected_features: list[str]
    risk_policy: dict[str, str]
    evaluation_metrics: dict[str, Any]


class AlertsListResponse(BaseModel):
    total_matching_alerts: int
    returned_count: int
    alerts: list[dict[str, Any]]


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize the trained detection engine once on server startup."""
    engine = RealTimeDetectionEngine()
    app.state.detector = engine
    app.state.sample_features = _load_sample_attack_features(engine.selected_features)
    yield


app = FastAPI(
    title="AI-Based Network Intrusion Detection API",
    description=(
        "Real-time intrusion detection and alerting REST API built on the CIC-IDS2017 "
        "preprocessing pipeline and tuned Random Forest classifier."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _get_detector() -> RealTimeDetectionEngine:
    detector = getattr(app.state, "detector", None)
    if detector is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection engine is not initialized.",
        )
    return detector


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check() -> HealthResponse:
    """Verify API availability and confirm ML artifacts are loaded in memory."""
    detector = _get_detector()
    return HealthResponse(
        status="healthy",
        service="network-intrusion-detection-api",
        model_loaded=MODEL_PATH.exists() and detector.model is not None,
        pipeline_loaded=PIPELINE_PATH.exists() and detector.pipeline is not None,
        expected_feature_count=len(detector.selected_features),
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.get("/sample-request", response_model=TrafficFlowRequest, tags=["Detection"])
def get_sample_request() -> TrafficFlowRequest:
    """Return a ready-to-use sample traffic payload for testing POST /predict in Swagger UI."""
    detector = _get_detector()
    sample_features = getattr(app.state, "sample_features", None) or {
        feat: 0.0 for feat in detector.selected_features
    }
    return TrafficFlowRequest(
        features=sample_features,
        source="swagger-ui-sample",
        log_alert=True,
    )


@app.post("/predict", response_model=PredictionResponse, tags=["Detection"])
def predict_traffic_flow(payload: TrafficFlowRequest) -> PredictionResponse:
    """
    Validate an incoming network traffic flow record, apply the fitted preprocessing
    pipeline, run ML classification, assign a risk level, and emit an alert if suspicious.
    """
    detector = _get_detector()

    missing_features = [f for f in detector.selected_features if f not in payload.features]
    if missing_features:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "error": "Missing required network flow features.",
                "missing_count": len(missing_features),
                "expected_count": len(detector.selected_features),
                "missing_features_preview": missing_features[:10],
                "hint": "Call GET /sample-request or GET /model-info to inspect all required feature names.",
            },
        )

    validated_source_ip: str | None = None
    if payload.source_ip and payload.source_ip.strip():
        try:
            validated_source_ip = str(ipaddress.ip_address(payload.source_ip.strip()))
        except ValueError:
            validated_source_ip = None

    try:
        result = detector.predict_record(
            traffic_record=payload.features,
            source=payload.source,
            log_alerts=payload.log_alert,
            source_ip=validated_source_ip,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid flow feature values: {exc}",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Model inference failed: {exc}",
        ) from exc

    return PredictionResponse(**result)


@app.get("/model-info", response_model=ModelInfoResponse, tags=["Metadata"])
def get_model_info() -> ModelInfoResponse:
    """Return model metadata, expected feature schema, risk rules, and test metrics."""
    detector = _get_detector()

    evaluation_metrics: dict[str, Any] = {}
    if COMPARISON_PATH.exists():
        raw_comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
        improved = raw_comp.get("improved_random_forest", {})
        evaluation_metrics = {
            "accuracy": improved.get("accuracy"),
            "weighted_f1": improved.get("weighted_f1"),
            "macro_f1": improved.get("macro_f1"),
            "binary_attack_precision": improved.get("binary_attack_precision"),
            "binary_attack_recall": improved.get("binary_attack_recall"),
            "binary_attack_f1": improved.get("binary_attack_f1"),
            "test_samples": improved.get("test_samples"),
        }

    metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8")) if METADATA_PATH.exists() else {}

    return ModelInfoResponse(
        model_name=metadata.get("selected_model", "Tuned Random Forest Classifier"),
        model_artifact=str(MODEL_PATH),
        pipeline_artifact=str(PIPELINE_PATH),
        supported_classes=detector.class_names,
        expected_feature_count=len(detector.selected_features),
        selected_features=detector.selected_features,
        risk_policy={
            "LOW": "Normal (BENIGN) traffic",
            "MEDIUM": "Malicious traffic with confidence < 0.75 (queue for analyst review)",
            "HIGH": "Malicious traffic with confidence >= 0.75",
            "CRITICAL": "High-impact attack family (DDoS, Bot, Infiltration, Heartbleed, Sql Injection) with confidence >= 0.85",
        },
        evaluation_metrics=evaluation_metrics,
    )


@app.get("/alerts", response_model=AlertsListResponse, tags=["Alerts"])
def list_alerts(
    limit: int = Query(default=20, ge=1, le=200, description="Maximum number of recent alerts to return."),
    risk: str | None = Query(
        default=None,
        description="Optional filter by risk level (MEDIUM, HIGH, or CRITICAL).",
    ),
) -> AlertsListResponse:
    """Retrieve recent intrusion alerts logged by the detection engine (newest first)."""
    if not ALERTS_LOG_PATH.exists():
        return AlertsListResponse(total_matching_alerts=0, returned_count=0, alerts=[])

    records: list[dict[str, Any]] = []
    for line in ALERTS_LOG_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    if risk:
        target_risk = risk.strip().upper()
        if target_risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid 'risk' filter. Allowed values: LOW, MEDIUM, HIGH, CRITICAL.",
            )
        records = [r for r in records if str(r.get("risk", "")).upper() == target_risk]

    records.reverse()
    sliced = records[:limit]
    return AlertsListResponse(
        total_matching_alerts=len(records),
        returned_count=len(sliced),
        alerts=sliced,
    )