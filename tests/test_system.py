"""Comprehensive unit and integration tests for the Network Intrusion Detection System."""

from collections.abc import Iterator

from fastapi.testclient import TestClient
import pytest

from src.api.main import app
from src.config import get_settings
from src.utils.logger import get_logger


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    """Start FastAPI with lifespan events so model and pipeline artifacts load before tests."""
    with TestClient(app) as test_client:
        yield test_client


def test_settings_and_logger_initialization() -> None:
    """Verify centralized configuration and rotating file logger initialize cleanly."""
    settings = get_settings()
    assert settings.api_port == 8000
    assert settings.model_path.exists(), f"Missing model artifact at {settings.model_path}"
    assert settings.pipeline_path.exists(), f"Missing pipeline artifact at {settings.pipeline_path}"

    logger = get_logger("tests.system")
    logger.info("Automated test suite initialized successfully.")
    log_file = settings.log_dir / settings.log_file
    assert log_file.exists()


def test_api_health_endpoint(client: TestClient) -> None:
    """Verify GET /health confirms model and preprocessing artifacts are loaded."""
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["model_loaded"] is True
    assert body["pipeline_loaded"] is True
    assert body["expected_feature_count"] == 69


def test_api_model_info_endpoint(client: TestClient) -> None:
    """Verify GET /model-info exposes expected feature schema, classes, and metrics."""
    response = client.get("/model-info")
    assert response.status_code == 200
    body = response.json()
    assert len(body["selected_features"]) == 69
    assert "BENIGN" in body["supported_classes"]
    assert "DDoS" in body["supported_classes"]
    assert "CRITICAL" in body["risk_policy"]
    assert body["evaluation_metrics"]["accuracy"] > 0.95


def test_preprocessing_and_model_valid_input(client: TestClient) -> None:
    """Test valid 69-feature traffic flow passes preprocessing and returns expected model schema."""
    sample_resp = client.get("/sample-request")
    assert sample_resp.status_code == 200
    sample_payload = sample_resp.json()
    assert len(sample_payload["features"]) == 69

    sample_payload["log_alert"] = False
    sample_payload["source"] = "pytest-unit"

    pred_resp = client.post("/predict", json=sample_payload)
    assert pred_resp.status_code == 200
    result = pred_resp.json()

    assert result["prediction"] in {"Normal", "Malicious"}
    assert 0.0 <= result["confidence"] <= 1.0
    assert 0.0 <= result["malicious_probability"] <= 1.0
    assert result["risk"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert isinstance(result["detected_class"], str)
    assert result["latency_ms"] >= 0.0


def test_preprocessing_missing_and_invalid_inputs(client: TestClient) -> None:
    """Verify API and preprocessing reject incomplete, empty, or malformed feature payloads."""
    partial_resp = client.post(
        "/predict",
        json={"features": {"Destination Port": 80}, "source": "pytest-invalid", "log_alert": False},
    )
    assert partial_resp.status_code == 422
    detail = partial_resp.json()["detail"]
    assert detail["missing_count"] == 68
    assert detail["expected_count"] == 69

    empty_resp = client.post("/predict", json={})
    assert empty_resp.status_code == 422

    bad_type_resp = client.post(
        "/predict",
        json={"features": {"Destination Port": "not-a-number"}, "log_alert": False},
    )
    assert bad_type_resp.status_code == 422


def test_preprocessing_extra_features_and_zero_vector_handling(client: TestClient) -> None:
    """Verify feature alignment ignores extra columns and safely processes boundary zero values."""
    info = client.get("/model-info").json()
    zero_features = {feat: 0.0 for feat in info["selected_features"]}
    zero_features["Extra_Unseen_Column"] = 999.0

    resp = client.post(
        "/predict",
        json={"features": zero_features, "source": "pytest-boundary", "log_alert": False},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["prediction"] in {"Normal", "Malicious"}


def test_end_to_end_integration_traffic_to_alerts(client: TestClient) -> None:
    """Integration test: Traffic -> Preprocessing -> Model -> API /predict -> Alert -> GET /alerts."""
    sample = client.get("/sample-request").json()
    traffic = dict(sample["features"])
    traffic["Destination Port"] = 80
    traffic["Flow Duration"] = 1200
    traffic["Total Fwd Packets"] = 500
    traffic["Flow Packets/s"] = 416666.0
    traffic["Flow Bytes/s"] = 25000000.0

    pred_resp = client.post(
        "/predict",
        json={"features": traffic, "source": "pytest-integration", "log_alert": True},
    )
    assert pred_resp.status_code == 200
    pred_body = pred_resp.json()

    alerts_resp = client.get("/alerts", params={"limit": 5})
    assert alerts_resp.status_code == 200
    alerts_body = alerts_resp.json()
    assert "alerts" in alerts_body
    assert isinstance(alerts_body["alerts"], list)

    if pred_body["prediction"] == "Malicious":
        assert pred_body["alert"] is not None
        assert pred_body["alert"]["alert_id"].startswith("ALERT-")
        assert any(a["alert_id"] == pred_body["alert"]["alert_id"] for a in alerts_body["alerts"])