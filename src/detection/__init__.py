"""Real-time intrusion detection engine for simulated network traffic records."""

from src.detection.detector import RealTimeDetectionEngine, assign_risk_level, run_simulated_stream

__all__ = ["RealTimeDetectionEngine", "assign_risk_level", "run_simulated_stream"]