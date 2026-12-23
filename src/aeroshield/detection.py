from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support, accuracy_score
import joblib

from .features import FEATURE_COLUMNS


MODEL_FEATURES = [
    "delta_t_seconds",
    "implied_speed_mps",
    "reported_speed_mps",
    "speed_delta_mps",
    "acceleration_mps2",
    "heading_change_deg",
    "altitude_change_m",
    "vertical_rate_mps",
    "time_gap_anomaly",
    "speed_anomaly",
    "altitude_anomaly",
    "heading_anomaly",
    "jump_anomaly",
    "missing_fields_ratio",
]

CLASS_NORMAL = "Normal"
CLASS_SUSPICIOUS = "Suspicious Behaviour"
CLASS_POSSIBLE_SPOOFING = "Possible Spoofing"
CLASS_POSSIBLE_REPLAY = "Possible Replay"
CLASS_POSSIBLE_INJECTION = "Possible Injection"
CLASS_POSSIBLE_MODIFICATION = "Possible Modification"
CLASS_POSSIBLE_DATA_INTERRUPTION = "Possible Data Interruption"
CLASS_UNCLASSIFIED = "Unclassified Anomaly"


def _prepare_X(df: pd.DataFrame) -> pd.DataFrame:
    X = df.copy()
    for col in MODEL_FEATURES:
        if col not in X.columns:
            X[col] = 0.0
    X = X[MODEL_FEATURES].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    # Clip extreme values to stabilize IsolationForest
    X = X.clip(lower=-1e6, upper=1e6)
    return X


@dataclass
class DetectionResult:
    is_anomaly: bool
    anomaly_score: float  # 0..1 (higher = more anomalous)
    predicted_class: str
    confidence: float
    evidence: Dict
    explanation: str
    model_name: str


class IsolationForestDetector:
    """Unsupervised baseline detector. Trained on normal/mostly-normal observations."""

    def __init__(self, random_state: int = 42):
        self.random_state = random_state
        self.model: Optional[IsolationForest] = None
        self.feature_names = MODEL_FEATURES[:]
        self.train_stats: Dict = {}

    def fit(self, df: pd.DataFrame, contamination: float = 0.05) -> "IsolationForestDetector":
        X = _prepare_X(df)
        self.model = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(X)
        train_inv = -self.model.decision_function(X).astype(float)
        train_med = float(np.median(train_inv)) if len(train_inv) else 0.0
        train_mad = float(np.median(np.abs(train_inv - train_med))) if len(train_inv) else 0.0
        train_scale = (train_mad * 1.4826) if train_mad > 1e-9 else (float(np.std(train_inv)) if len(train_inv) else 1.0)
        if not np.isfinite(train_scale) or train_scale <= 1e-9:
            train_scale = 1.0
        self.train_stats = {
            "n_samples": int(len(X)),
            "contamination": contamination,
            "feature_means": X.mean().to_dict(),
            "feature_stds": X.std(ddof=0).replace(0, 1).to_dict(),
            "score_median": train_med,
            "score_scale": float(train_scale),
            "score_p95": float(np.percentile(train_inv, 95)) if len(train_inv) else train_med,
        }
        return self

    def _score_to_01(self, raw_scores: np.ndarray) -> np.ndarray:
        """Convert sklearn decision_function (higher = more normal) to 0..1 anomaly score.
        Uses a robust sigmoid-style mapping so isolated anomalies score higher than normal points.
        This is an indicator score, not a calibrated attack probability.
        """
        inv = -raw_scores.astype(float)  # higher = more anomalous
        # Prefer training-set robust center/scale. Using the prediction batch
        # itself would make scores transductive (the same observation could get
        # a different score depending on what else was in the batch).
        med = self.train_stats.get("score_median")
        scale = self.train_stats.get("score_scale")
        if med is None or scale is None or not np.isfinite(float(scale)) or float(scale) <= 1e-9:
            med = float(np.median(inv)) if len(inv) else 0.0
            mad = float(np.median(np.abs(inv - med))) if len(inv) else 0.0
            scale = (mad * 1.4826) if mad > 1e-9 else (float(np.std(inv)) if len(inv) else 1.0)
            if not np.isfinite(scale) or scale <= 1e-9:
                scale = 1.0
        z = (inv - float(med)) / float(scale)
        # Map z to 0..1 (z~0 normal => ~0.35, z>2 anomalous => >0.8)
        score = 1.0 / (1.0 + np.exp(-1.2 * (z - 0.5)))
        return np.clip(score, 0.0, 1.0)

    def predict(self, df: pd.DataFrame) -> List[Dict]:
        if self.model is None:
            raise RuntimeError("Model not trained/loaded.")
        X = _prepare_X(df)
        raw = self.model.decision_function(X)  # higher = normal
        scores = self._score_to_01(raw)
        preds = self.model.predict(X)  # -1 anomaly, 1 normal
        results = []
        for i, (score, pred) in enumerate(zip(scores, preds)):
            results.append({
                "is_anomaly": bool(pred == -1 or score >= 0.80),
                "anomaly_score": float(round(float(score), 4)),
            })
        return results

    def save(self, path: str) -> None:
        joblib.dump({"model": self.model, "feature_names": self.feature_names, "train_stats": self.train_stats}, path)

    @classmethod
    def load(cls, path: str) -> "IsolationForestDetector":
        obj = joblib.load(path)
        inst = cls()
        inst.model = obj["model"]
        inst.feature_names = obj.get("feature_names", MODEL_FEATURES[:])
        inst.train_stats = obj.get("train_stats", {})
        return inst


class SupervisedRandomForestDetector:
    """Optional supervised classifier when labels are available (e.g., synthetic attack labels)."""

    def __init__(self, random_state: int = 42):
        self.random_state = random_state
        self.model: Optional[RandomForestClassifier] = None
        self.feature_names = MODEL_FEATURES[:]
        self.classes_: List[str] = []

    def fit(self, df: pd.DataFrame, label_col: str = "label") -> "SupervisedRandomForestDetector":
        X = _prepare_X(df)
        y = df[label_col].astype(str)
        self.model = RandomForestClassifier(n_estimators=250, random_state=self.random_state, class_weight="balanced", n_jobs=-1)
        self.model.fit(X, y)
        self.classes_ = list(self.model.classes_)
        return self

    def predict(self, df: pd.DataFrame) -> List[Dict]:
        if self.model is None:
            raise RuntimeError("Model not trained/loaded.")
        X = _prepare_X(df)
        probs = self.model.predict_proba(X)
        pred_idx = np.argmax(probs, axis=1)
        results = []
        for i, idx in enumerate(pred_idx):
            label = str(self.model.classes_[idx])
            conf = float(probs[i, idx])
            # anomaly score: 1 - P(normal)
            if "Normal" in self.model.classes_:
                normal_idx = list(self.model.classes_).index("Normal")
                anomaly_score = 1.0 - float(probs[i, normal_idx])
            else:
                anomaly_score = conf if label != CLASS_NORMAL else 1.0 - conf
            results.append({
                "is_anomaly": label != CLASS_NORMAL,
                "anomaly_score": float(round(anomaly_score, 4)),
                "predicted_class": label,
                "confidence": float(round(conf, 4)),
            })
        return results

    def save(self, path: str) -> None:
        joblib.dump({"model": self.model, "feature_names": self.feature_names, "classes": self.classes_}, path)

    @classmethod
    def load(cls, path: str) -> "SupervisedRandomForestDetector":
        obj = joblib.load(path)
        inst = cls()
        inst.model = obj["model"]
        inst.feature_names = obj.get("feature_names", MODEL_FEATURES[:])
        inst.classes_ = obj.get("classes", [])
        return inst


def classify_threat(row: pd.Series, *, has_context_gap: bool = False) -> Tuple[str, Dict, str]:
    """Rule-assisted threat classification based on evidence. Returns (label, evidence, uncertainty).

    This is a defensive, evidence-based classifier. It does NOT confirm attacks.
    """
    evidence = {}
    reasons = []
    dt = float(row.get("delta_t_seconds") or 0)
    speed = float(row.get("implied_speed_mps") or 0)
    reported_speed = float(row.get("reported_speed_mps") or 0)
    heading_change = float(row.get("heading_change_deg") or 0)
    alt_change = float(row.get("altitude_change_m") or 0)
    jump = float(row.get("position_jump_m") or 0)
    gap = float(row.get("time_gap_anomaly") or 0)
    speed_anom = float(row.get("speed_anomaly") or 0)
    alt_anom = float(row.get("altitude_anomaly") or 0)
    hdg_anom = float(row.get("heading_anomaly") or 0)
    jump_anom = float(row.get("jump_anomaly") or 0)
    missing = float(row.get("missing_fields_ratio") or 0)
    heading_bearing_diff = float(row.get("heading_bearing_diff_deg") or 0)

    evidence.update({
        "delta_t_seconds": round(dt, 3),
        "implied_speed_mps": round(speed, 3),
        "reported_speed_mps": round(reported_speed, 3),
        "heading_change_deg": round(heading_change, 3),
        "altitude_change_m": round(alt_change, 3),
        "position_jump_m": round(jump, 3),
        "time_gap_anomaly": round(gap, 4),
        "speed_anomaly": round(speed_anom, 4),
        "altitude_anomaly": round(alt_anom, 4),
        "heading_anomaly": round(hdg_anom, 4),
        "jump_anomaly": round(jump_anom, 4),
        "missing_fields_ratio": round(missing, 4),
        "heading_bearing_diff_deg": round(heading_bearing_diff, 3),
    })

    # Data interruption / availability anomaly
    if gap >= 0.6 or dt >= 120:
        reasons.append("large_time_gap")
        evidence["indicator"] = "message_gap"
        return CLASS_POSSIBLE_DATA_INTERRUPTION, evidence, (
            "Message gap detected. This may indicate data interruption, receiver issues, or coverage gaps; "
            "it is not by itself proof of a network-level denial-of-service attack."
        )

    # Replay-like: a fresh timestamp with essentially no movement despite a
    # reported airborne speed. Reported speed magnitude alone must not veto
    # this rule: stale/repeated reports often retain the original velocity.
    if dt > 0 and dt <= 5 and jump <= 25 and speed <= 10 and reported_speed >= 20 and alt_anom < 0.5 and hdg_anom < 0.5:
        evidence["indicator"] = "stale_repeated_observation"
        return CLASS_POSSIBLE_REPLAY, evidence, (
            "Observation appears stale/repeated: timestamp advances but position barely moves despite reported speed. "
            "This is only a replay-like indicator; confirm with message timestamps, duplicates, and source logs."
        )

    # Injection-like: sudden impossible jump / appearance pattern (conservative)
    if jump_anom >= 0.8 and speed_anom >= 0.7 and (heading_change >= 90 or alt_change >= 1000):
        evidence["indicator"] = "implausible_position_jump"
        unc = "Implausible jump detected. Could indicate injection/spoofing, data corruption, or sensor/source error."
        if has_context_gap:
            unc += " No corroborating flight context available; absence of corroboration is not proof of injection."
        return CLASS_POSSIBLE_INJECTION, evidence, unc

    # Spoofing-like: inconsistent identity/position dynamics, including a
    # reported heading that disagrees strongly with observed ground bearing
    # while speed/jump evidence is also abnormal.
    if (
        (jump_anom >= 0.6 and speed_anom >= 0.5)
        or (hdg_anom >= 0.7 and jump_anom >= 0.4)
        or (heading_bearing_diff >= 75 and jump_anom >= 0.4 and speed_anom >= 0.5)
    ):
        evidence["indicator"] = "identity_position_inconsistency"
        return CLASS_POSSIBLE_SPOOFING, evidence, (
            "Trajectory/identity-position consistency is suspicious. This may indicate spoofing or data quality issues; corroborate with independent sources."
        )

    # Modification-like: isolated field inconsistency (e.g., heading/altitude sudden change without position jump)
    if (alt_anom >= 0.6 or hdg_anom >= 0.6) and jump_anom < 0.4:
        evidence["indicator"] = "field_inconsistency"
        return CLASS_POSSIBLE_MODIFICATION, evidence, (
            "Observed field change is inconsistent with nearby motion. May indicate message modification or noisy data."
        )

    # Generic anomaly
    if any(v >= 0.5 for v in (speed_anom, alt_anom, hdg_anom, jump_anom, gap)):
        evidence["indicator"] = "multi_feature_anomaly"
        return CLASS_SUSPICIOUS, evidence, "Anomalous behaviour detected; insufficient evidence to assign a specific threat class."

    return CLASS_UNCLASSIFIED, evidence, "Anomaly flagged by model but rule-based evidence is weak; analyst review required."


def evaluate_predictions(y_true: List[str], y_pred: List[str], labels: Optional[List[str]] = None) -> Dict:
    labels = labels or sorted(list(set(y_true) | set(y_pred)))
    acc = accuracy_score(y_true, y_pred)
    precision, recall, f1, _ = precision_recall_fscore_support(y_true, y_pred, labels=labels, average="weighted", zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    report = classification_report(y_true, y_pred, labels=labels, zero_division=0, output_dict=True)
    # binary normal vs anomaly rates
    yt = [0 if y == CLASS_NORMAL else 1 for y in y_true]
    yp = [0 if y == CLASS_NORMAL else 1 for y in y_pred]
    tn = sum(1 for a, b in zip(yt, yp) if a == 0 and b == 0)
    fp = sum(1 for a, b in zip(yt, yp) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(yt, yp) if a == 1 and b == 0)
    tp = sum(1 for a, b in zip(yt, yp) if a == 1 and b == 1)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "accuracy": round(float(acc), 4),
        "precision_weighted": round(float(precision), 4),
        "recall_weighted": round(float(recall), 4),
        "f1_weighted": round(float(f1), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"labels": labels, "matrix": cm},
        "classification_report": report,
        "counts": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }
