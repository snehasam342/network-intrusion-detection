import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd


ARTIFACTS_DIR = Path("artifacts")
PIPELINE_PATH = ARTIFACTS_DIR / "preprocessing_pipeline.joblib"
ENCODER_PATH = ARTIFACTS_DIR / "label_encoder.joblib"
METADATA_PATH = ARTIFACTS_DIR / "feature_metadata.json"
MODEL_PATH = ARTIFACTS_DIR / "final_candidate_model.joblib"

ALERTS_LOG_PATH = ARTIFACTS_DIR / "alerts_log.jsonl"
DETECTION_SUMMARY_PATH = ARTIFACTS_DIR / "detection_summary.json"
DATA_DIR = Path("data")


def assign_risk_level(prediction: str, detected_class: str, confidence: float) -> str:
    """
    Assign a clearly defined operational risk level:
    - LOW      : Normal (BENIGN) traffic
    - MEDIUM   : Malicious traffic with confidence < 0.75 (borderline; queue for analyst review)
    - HIGH     : Malicious traffic with confidence >= 0.75
    - CRITICAL : High-impact attack families (DDoS, Bot, Infiltration, Heartbleed, Sql Injection) with confidence >= 0.85
    """
    if prediction == "Normal":
        return "LOW"

    critical_families = ("ddos", "bot", "infiltration", "heartbleed", "sql injection")
    if any(family in detected_class.lower() for family in critical_families) and confidence >= 0.85:
        return "CRITICAL"
    if confidence >= 0.75:
        return "HIGH"
    return "MEDIUM"


class RealTimeDetectionEngine:
    """
    Real-time intrusion detection engine that processes one simulated network traffic
    record at a time using the saved preprocessing pipeline and tuned ML model.
    """

    def __init__(
        self,
        pipeline_path: Path = PIPELINE_PATH,
        encoder_path: Path = ENCODER_PATH,
        metadata_path: Path = METADATA_PATH,
        model_path: Path = MODEL_PATH,
    ) -> None:
        for required_file in (pipeline_path, encoder_path, metadata_path, model_path):
            if not required_file.exists():
                raise FileNotFoundError(
                    f"Missing required artifact '{required_file}'. Complete Days 3–5 first."
                )

        self.pipeline = joblib.load(pipeline_path)
        self.label_encoder = joblib.load(encoder_path)
        self.model = joblib.load(model_path)

        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        self.selected_features: list[str] = metadata["selected_features"]
        self.class_names: list[str] = [
            metadata["class_mapping"][str(i)] for i in range(len(metadata["class_mapping"]))
        ]
        self.benign_index: int = self.class_names.index("BENIGN")

    def _preprocess_record(self, traffic_record: dict[str, Any]) -> np.ndarray:
        """Clean and transform one incoming traffic record using the fitted Day 3 pipeline."""
        cleaned_record = {str(k).strip(): v for k, v in traffic_record.items()}

        missing = [feat for feat in self.selected_features if feat not in cleaned_record]
        if missing:
            raise ValueError(
                f"Traffic record is missing {len(missing)} required features (e.g., {missing[:3]})."
            )

        row_df = pd.DataFrame([{feat: cleaned_record[feat] for feat in self.selected_features}])
        row_df = row_df.apply(pd.to_numeric, errors="coerce")
        row_df.replace([np.inf, -np.inf], np.nan, inplace=True)

        return self.pipeline.transform(row_df)

    def predict_record(
        self,
        traffic_record: dict[str, Any],
        source: str = "simulated-traffic-stream",
        log_alerts: bool = True,
        source_ip: str | None = None,
    ) -> dict[str, Any]:
        """
        Inspect a single network traffic record and return its prediction, confidence,
        risk level, and alert payload (if suspicious/malicious).
        """
        start_time = time.perf_counter()
        X_scaled = self._preprocess_record(traffic_record)

        pred_id = int(self.model.predict(X_scaled)[0])
        detected_class = str(self.label_encoder.inverse_transform([pred_id])[0])
        prediction = "Normal" if detected_class == "BENIGN" else "Malicious"

        if hasattr(self.model, "predict_proba"):
            proba_row = self.model.predict_proba(X_scaled)[0]
            confidence = round(float(np.max(proba_row)), 4)
            malicious_probability = round(float(1.0 - proba_row[self.benign_index]), 4)
        else:
            confidence = None
            malicious_probability = None

        risk = assign_risk_level(
            prediction=prediction,
            detected_class=detected_class,
            confidence=confidence if confidence is not None else 1.0,
        )
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)

        # Core detection result matching the standard schema
        result: dict[str, Any] = {
            "prediction": prediction,
            "confidence": confidence,
            "risk": risk,
            "detected_class": detected_class,
            "malicious_probability": malicious_probability,
            "latency_ms": latency_ms,
        }

        # Generate and persist a structured alert for suspicious/malicious traffic
        if prediction == "Malicious":
            cleaned_keys = {str(k).strip(): v for k, v in traffic_record.items()}
            dest_port = None
            if "Destination Port" in cleaned_keys and pd.notna(cleaned_keys["Destination Port"]):
                dest_port = int(float(cleaned_keys["Destination Port"]))

            alert_record = {
                "alert_id": f"ALERT-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": source,
                "source_ip": source_ip,
                "prediction": prediction,
                "detected_class": detected_class,
                "confidence": confidence,
                "risk": risk,
                "destination_port": dest_port,
                "message": (
                    f"Suspicious traffic detected ({detected_class}) with "
                    f"{(confidence or 0.0) * 100:.1f}% confidence [Risk: {risk}]"
                ),
            }
            result["alert"] = alert_record

            if log_alerts:
                ALERTS_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
                with ALERTS_LOG_PATH.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(alert_record) + "\n")

        return result


def load_simulated_traffic(n_normal: int = 12, n_malicious: int = 12) -> list[tuple[dict[str, Any], str]]:
    """
    Sample real flow records from CIC-IDS2017 CSV files to simulate incoming
    network traffic records for offline real-time engine testing.
    """
    csv_files = sorted(DATA_DIR.rglob("*.csv"))
    if not csv_files:
        raise FileNotFoundError("No CIC-IDS2017 CSV files found inside 'data/'.")

    normal_frames = []
    malicious_frames = []

    for csv_path in csv_files:
        chunk = pd.read_csv(csv_path, nrows=25_000, low_memory=False)
        chunk.columns = [str(c).strip() for c in chunk.columns]
        if "Label" not in chunk.columns:
            continue

        benign_rows = chunk[chunk["Label"] == "BENIGN"]
        attack_rows = chunk[chunk["Label"] != "BENIGN"]

        if len(benign_rows) > 0 and len(normal_frames) < 4:
            normal_frames.append(benign_rows.sample(n=min(4, len(benign_rows)), random_state=42))
        if len(attack_rows) > 0:
            malicious_frames.append(attack_rows.sample(n=min(4, len(attack_rows)), random_state=42))

    normal_df = pd.concat(normal_frames, ignore_index=True).head(n_normal)
    malicious_df = pd.concat(malicious_frames, ignore_index=True)
    if len(malicious_df) > n_malicious:
        malicious_df = malicious_df.sample(n=n_malicious, random_state=42)

    combined = pd.concat([normal_df, malicious_df], ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=42).reset_index(drop=True)

    records: list[tuple[dict[str, Any], str]] = []
    for _, row in combined.iterrows():
        actual_label = str(row["Label"])
        feature_dict = row.drop(labels=["Label"]).to_dict()
        records.append((feature_dict, actual_label))

    return records


def run_simulated_stream() -> dict[str, Any]:
    """Run the Day 7 real-time detection engine over simulated incoming traffic records."""
    print("=" * 90)
    print("DAY 7: REAL-TIME INTRUSION DETECTION ENGINE (SIMULATED TRAFFIC STREAM)")
    print("=" * 90)

    if ALERTS_LOG_PATH.exists():
        ALERTS_LOG_PATH.unlink()

    engine = RealTimeDetectionEngine()
    print(f"[Loaded] Preprocessing Pipeline : {PIPELINE_PATH}")
    print(f"[Loaded] Trained ML Model       : {MODEL_PATH}")
    print(f"[Loaded] Expected Features      : {len(engine.selected_features)} flow features")
    print("[Notice] Traffic source is SIMULATED from stored CIC-IDS2017 flow records.\n")

    simulated_records = load_simulated_traffic(n_normal=12, n_malicious=12)

    total_records = len(simulated_records)
    malicious_count = 0
    normal_count = 0
    correct_binary = 0
    latencies: list[float] = []
    sample_malicious_output: dict[str, Any] | None = None

    print(f"{'REC':<5} | {'PREDICTION':<10} | {'CONF':<7} | {'RISK':<8} | {'DETECTED CLASS':<24} | {'ACTUAL LABEL'}")
    print("-" * 90)

    for idx, (record, actual_label) in enumerate(simulated_records, start=1):
        output = engine.predict_record(record, source="simulated-cicids2017-stream", log_alerts=True)
        latencies.append(output["latency_ms"])

        actual_binary = "Normal" if actual_label == "BENIGN" else "Malicious"
        if output["prediction"] == actual_binary:
            correct_binary += 1

        if output["prediction"] == "Malicious":
            malicious_count += 1
            if sample_malicious_output is None:
                sample_malicious_output = {
                    "prediction": output["prediction"],
                    "confidence": output["confidence"],
                    "risk": output["risk"],
                }
        else:
            normal_count += 1

        conf_str = f"{output['confidence']:.2f}" if output["confidence"] is not None else "N/A"
        print(
            f"#{idx:<4} | {output['prediction']:<10} | {conf_str:<7} | {output['risk']:<8} | "
            f"{output['detected_class']:<24} | {actual_label}"
        )

        if "alert" in output:
            print(f"      >>> [ALERT GENERATED] {output['alert']['alert_id']}: {output['alert']['message']}")

        time.sleep(0.05)

    avg_latency_ms = round(float(np.mean(latencies)), 3)
    summary = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "traffic_mode": "simulated_cicids2017_records",
        "records_processed": total_records,
        "normal_predictions": normal_count,
        "malicious_predictions": malicious_count,
        "alerts_generated": malicious_count,
        "binary_detection_accuracy": round(correct_binary / max(total_records, 1), 4),
        "avg_record_latency_ms": avg_latency_ms,
        "sample_output": sample_malicious_output,
        "alerts_log_path": str(ALERTS_LOG_PATH),
    }
    DETECTION_SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n" + "=" * 90)
    print("DAY 7 DETECTION ENGINE SUMMARY")
    print("=" * 90)
    print(f"Simulated Records Processed : {total_records}")
    print(f"Normal Traffic Cleared      : {normal_count}")
    print(f"Malicious Traffic Flagged   : {malicious_count}")
    print(f"Binary Detection Accuracy   : {summary['binary_detection_accuracy'] * 100:.2f}%")
    print(f"Average Per-Record Latency  : {avg_latency_ms:.2f} ms")
    if sample_malicious_output:
        print("\nExample Malicious Record Output:")
        print(json.dumps(sample_malicious_output, indent=2))
    print(f"\n[Saved] Alert Log File      : {ALERTS_LOG_PATH}")
    print(f"[Saved] Run Summary JSON    : {DETECTION_SUMMARY_PATH}")
    print("\nDAY 7 REAL-TIME DETECTION ENGINE COMPLETE!")

    return summary


if __name__ == "__main__":
    run_simulated_stream()