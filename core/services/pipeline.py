from __future__ import annotations

import csv
import io
import json
import math
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone as djtz

from aeroshield.ingest import load_adsb_file, validate_and_normalize
from aeroshield.features import extract_features, FEATURE_COLUMNS
from aeroshield.detection import (
    IsolationForestDetector, SupervisedRandomForestDetector,
    classify_threat, evaluate_predictions, MODEL_FEATURES,
    CLASS_NORMAL, CLASS_SUSPICIOUS,
)
from aeroshield.severity import assess_severity
from aeroshield.recommendations import get_recommendation

from core.models import (
    DatasetSource, Aircraft, FlightSession, ADSBObservation, FlightContext,
    ExtractedFeature, ModelVersion, ModelPrediction, AnomalyEvent,
    SeverityAssessment, SecurityAlert, SecurityIncident, AuditLog, RecoveryRecord,
)


def _ensure_utc(dt):
    if dt is None:
        return None
    if isinstance(dt, pd.Timestamp):
        dt = dt.to_pydatetime()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_or_create_aircraft(icao24: str, callsign: str = "") -> Aircraft:
    ac, _ = Aircraft.objects.get_or_create(icao24=icao24.lower().strip())
    if callsign and callsign.strip() and ac.callsign != callsign.strip():
        ac.callsign = callsign.strip()
    return ac


def import_dataset(
    *,
    file_path: str,
    name: str,
    original_source: str,
    kind: str = "simulated",
    description: str = "",
    attack_labels_synthetic: bool = False,
    attack_labels_original: bool = False,
    source_url: str = "",
    license_notes: str = "",
    actor=None,
) -> Tuple[DatasetSource, Dict]:
    """Load, validate, store observations. Returns (dataset, report_dict)."""
    df = load_adsb_file(file_path)
    df, report = validate_and_normalize(df, source_name=name)
    if report.has_blocking_errors:
        return None, {"error": "Dataset missing required columns", "report": report.to_dict()}

    with transaction.atomic():
        ds = DatasetSource.objects.create(
            name=name,
            original_source=original_source,
            source_url=source_url,
            description=description,
            kind=kind,
            attack_labels_original=attack_labels_original,
            attack_labels_synthetic=attack_labels_synthetic,
            license_notes=license_notes,
            file_name=os.path.basename(file_path),
            row_count=len(df),
            field_description={c: str(df[c].dtype) for c in df.columns},
            processing_history=[{"step": "ingest", "at": djtz.now().isoformat(), "rows": len(df), "file": os.path.basename(file_path)}],
        )

        obs_objects = []
        aircraft_cache = {}
        for _, row in df.iterrows():
            icao = str(row.get("icao24", "")).lower().strip()
            if not icao or icao == "nan":
                continue
            ac = aircraft_cache.get(icao)
            if ac is None:
                ac = get_or_create_aircraft(icao, str(row.get("callsign") or ""))
                aircraft_cache[icao] = ac
            ts = _ensure_utc(row.get("timestamp"))
            if ts is None:
                continue
            obs = ADSBObservation(
                dataset=ds,
                aircraft=ac,
                timestamp=ts,
                callsign=str(row.get("callsign") or ""),
                latitude=_safe_float(row.get("latitude")),
                longitude=_safe_float(row.get("longitude")),
                baro_altitude=_safe_float(row.get("baro_altitude")),
                geo_altitude=_safe_float(row.get("geo_altitude")),
                velocity=_safe_float(row.get("velocity")),
                heading=_safe_float(row.get("heading")),
                vertical_rate=_safe_float(row.get("vertical_rate")),
                on_ground=_safe_bool(row.get("on_ground")),
                squawk=str(row.get("squawk") or "") if not pd.isna(row.get("squawk")) else "",
                source=str(row.get("source") or "") if not pd.isna(row.get("source")) else "",
                raw_payload={k: _json_safe(row.get(k)) for k in df.columns if k in ["timestamp","icao24","callsign","latitude","longitude","baro_altitude","geo_altitude","velocity","heading","vertical_rate","on_ground"]},
                data_quality_flag=str(row.get("data_quality_flag") or "ok"),
                is_simulated_attack=bool(row.get("is_simulated_attack")) if "is_simulated_attack" in row and not pd.isna(row.get("is_simulated_attack")) else False,
                simulated_attack_type=str(row.get("simulated_attack_type") or "") if "simulated_attack_type" in row else "",
            )
            obs_objects.append(obs)
        ADSBObservation.objects.bulk_create(obs_objects, batch_size=1000)

        # Update aircraft summaries
        for icao, ac in aircraft_cache.items():
            qs = ADSBObservation.objects.filter(aircraft=ac).order_by("timestamp")
            last = qs.last()
            first = qs.first()
            if first:
                ac.first_seen = first.timestamp
            if last:
                ac.last_seen = last.timestamp
                ac.last_latitude = last.latitude
                ac.last_longitude = last.longitude
                ac.last_altitude = last.baro_altitude if last.baro_altitude is not None else last.geo_altitude
                ac.last_velocity = last.velocity
                ac.last_heading = last.heading
                ac.callsign = last.callsign or ac.callsign
            ac.observation_count = qs.count()
            ac.save()

        # Create flight sessions per aircraft (split on > 30 min gap)
        for icao, ac in aircraft_cache.items():
            _create_sessions_for_aircraft(ac, ds)

        AuditLog.objects.create(
            actor=actor, action="dataset_imported", target_type="DatasetSource", target_id=str(ds.id),
            details=_clean_json({"name": name, "rows": len(df), "valid_rows": report.valid_rows, "invalid_rows": report.invalid_rows})
        )

    return ds, {"report": report.to_dict(), "dataset_id": ds.id, "stored_rows": len(obs_objects)}


def _create_sessions_for_aircraft(aircraft: Aircraft, dataset: DatasetSource, gap_minutes: int = 30):
    obs = list(ADSBObservation.objects.filter(aircraft=aircraft, dataset=dataset).order_by("timestamp").values("id", "timestamp"))
    if not obs:
        return
    sessions = []
    current = [obs[0]]
    for prev, cur in zip(obs, obs[1:]):
        gap = (cur["timestamp"] - prev["timestamp"]).total_seconds()
        if gap > gap_minutes * 60:
            sessions.append(current)
            current = [cur]
        else:
            current.append(cur)
    sessions.append(current)
    for idx, sess in enumerate(sessions):
        fs = FlightSession.objects.create(
            aircraft=aircraft, dataset=dataset,
            session_key=f"{aircraft.icao24}-{dataset.id}-{idx+1}",
            start_time=sess[0]["timestamp"], end_time=sess[-1]["timestamp"],
            point_count=len(sess), is_simulated=(dataset.kind == "simulated"),
        )
        ADSBObservation.objects.filter(id__in=[o["id"] for o in sess]).update(session=fs)


def _safe_float(v):
    try:
        if v is None or (isinstance(v, float) and math.isnan(v)):
            return None
        if pd.isna(v):
            return None
        return float(v)
    except Exception:
        return None


def _safe_bool(v):
    if v is None or (isinstance(v, float) and pd.isna(v)):
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "1", "yes"): return True
    if s in ("false", "0", "no"): return False
    return None


def _json_safe(v):
    if v is None:
        return None
    try:
        if isinstance(v, float) and math.isnan(v):
            return None
        if pd.isna(v):
            return None
    except Exception:
        pass
    if isinstance(v, (pd.Timestamp, datetime)):
        return _ensure_utc(v).isoformat()
    if isinstance(v, (np.integer,)):
        return int(v)
    if isinstance(v, (np.floating,)):
        f = float(v)
        return None if math.isnan(f) or math.isinf(f) else f
    if isinstance(v, (np.bool_,)):
        return bool(v)
    if isinstance(v, float):
        if math.isnan(v) or math.isinf(v):
            return None
        return v
    if isinstance(v, dict):
        return {str(k): _json_safe(val) for k, val in v.items()}
    if isinstance(v, (list, tuple)):
        return [_json_safe(x) for x in v]
    return v if isinstance(v, (str, int, bool)) else str(v)


def _clean_json(obj):
    """Recursively make object JSON-safe for SQLite JSON_VALID."""
    return _json_safe(obj)



def build_feature_dataframe(dataset_id: Optional[int] = None) -> pd.DataFrame:
    qs = ADSBObservation.objects.select_related("aircraft", "dataset").all()
    if dataset_id:
        qs = qs.filter(dataset_id=dataset_id)
    rows = list(qs.values(
        "id", "aircraft_id", "aircraft__icao24", "timestamp", "callsign",
        "latitude", "longitude", "baro_altitude", "geo_altitude", "velocity",
        "heading", "vertical_rate", "on_ground", "data_quality_flag",
        "is_simulated_attack", "simulated_attack_type",
    ))
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df = df.rename(columns={"aircraft__icao24": "icao24", "id": "observation_id"})
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def run_feature_extraction(dataset_id: Optional[int] = None, actor=None) -> Dict:
    df = build_feature_dataframe(dataset_id=dataset_id)
    if df.empty:
        return {"error": "No observations found."}
    feat_df = extract_features(df)
    # Store features
    created = 0
    updated = 0
    for _, row in feat_df.iterrows():
        obs_id = int(row["observation_id"])
        aircraft_id = int(row["aircraft_id"])
        defaults = {
            "aircraft_id": aircraft_id,
            "delta_t_seconds": _safe_float(row.get("delta_t_seconds")),
            "distance_m": _safe_float(row.get("distance_m")),
            "ground_speed_mps": _safe_float(row.get("reported_speed_mps")),
            "acceleration_mps2": _safe_float(row.get("acceleration_mps2")),
            "heading_change_deg": _safe_float(row.get("heading_change_deg")),
            "altitude_change_m": _safe_float(row.get("altitude_change_m")),
            "vertical_rate_mps": _safe_float(row.get("vertical_rate_mps")),
            "position_jump_m": _safe_float(row.get("position_jump_m")),
            "implied_speed_mps": _safe_float(row.get("implied_speed_mps")),
            "time_gap_anomaly": float(row.get("time_gap_anomaly") or 0),
            "speed_anomaly": float(row.get("speed_anomaly") or 0),
            "altitude_anomaly": float(row.get("altitude_anomaly") or 0),
            "heading_anomaly": float(row.get("heading_anomaly") or 0),
            "jump_anomaly": float(row.get("jump_anomaly") or 0),
            "feature_vector": _clean_json({
                **{k: _safe_float(row.get(k)) for k in MODEL_FEATURES},
                "bearing_deg": _safe_float(row.get("bearing_deg")),
                "heading_bearing_diff_deg": _safe_float(row.get("heading_bearing_diff_deg")),
            }),
        }
        _, was_created = ExtractedFeature.objects.update_or_create(observation_id=obs_id, defaults=defaults)
        created += 1 if was_created else 0
        updated += 0 if was_created else 1
    AuditLog.objects.create(actor=actor, action="features_extracted", target_type="DatasetSource",
                           target_id=str(dataset_id or "all"), details=_clean_json({"created": created, "updated": updated, "rows": len(feat_df)}))
    return {"rows": len(feat_df), "created": created, "updated": updated}

def _obs_queryset_with_features(dataset_id: Optional[int] = None, only_unscored: bool = False):
    qs = ADSBObservation.objects.select_related("aircraft", "dataset", "features").filter(features__isnull=False)
    if dataset_id:
        qs = qs.filter(dataset_id=dataset_id)
    if only_unscored:
        qs = qs.filter(predictions__isnull=True)
    return qs.order_by("aircraft_id", "timestamp")


def _df_from_obs(qs) -> pd.DataFrame:
    rows = []
    for obs in qs:
        f = obs.features
        rows.append({
            "observation_id": obs.id,
            "aircraft_id": obs.aircraft_id,
            "icao24": obs.aircraft.icao24,
            "timestamp": obs.timestamp,
            "latitude": obs.latitude,
            "longitude": obs.longitude,
            "baro_altitude": obs.baro_altitude,
            "velocity": obs.velocity,
            "heading": obs.heading,
            "vertical_rate": obs.vertical_rate,
            "data_quality_flag": obs.data_quality_flag,
            "is_simulated_attack": obs.is_simulated_attack,
            "simulated_attack_type": obs.simulated_attack_type,
            "delta_t_seconds": f.delta_t_seconds,
            "implied_speed_mps": f.implied_speed_mps,
            "reported_speed_mps": f.ground_speed_mps,
            "speed_delta_mps": (abs((f.implied_speed_mps or 0) - (f.ground_speed_mps or 0)) if f.implied_speed_mps is not None and f.ground_speed_mps is not None else 0),
            "acceleration_mps2": f.acceleration_mps2,
            "heading_change_deg": f.heading_change_deg,
            "altitude_change_m": f.altitude_change_m,
            "vertical_rate_mps": f.vertical_rate_mps,
            "position_jump_m": f.position_jump_m,
            "time_gap_anomaly": f.time_gap_anomaly,
            "speed_anomaly": f.speed_anomaly,
            "altitude_anomaly": f.altitude_anomaly,
            "heading_anomaly": f.heading_anomaly,
            "jump_anomaly": f.jump_anomaly,
            "heading_bearing_diff_deg": float(f.feature_vector.get("heading_bearing_diff_deg", 0) or 0),
            "bearing_deg": float(f.feature_vector.get("bearing_deg", 0) or 0),
            "missing_fields_ratio": float(f.feature_vector.get("missing_fields_ratio", 0) or 0),
        })
    return pd.DataFrame(rows)


def train_isolation_forest(dataset_id: Optional[int] = None, *, contamination: float = 0.05, name: str = "aeroshield-iforest", actor=None) -> Dict:
    qs = _obs_queryset_with_features(dataset_id=dataset_id)
    df = _df_from_obs(qs)
    if df.empty:
        return {"error": "No feature rows available. Run feature extraction first."}
    # Train on non-attack / ok-quality observations when available (baseline)
    train_df = df.copy()
    if "is_simulated_attack" in train_df.columns:
        normal = train_df[~train_df["is_simulated_attack"].astype(bool)]
        if len(normal) >= 50:
            train_df = normal
    # also prefer ok quality
    ok = train_df[train_df["data_quality_flag"].isin(["ok", "implausible"])]
    if len(ok) >= 50:
        train_df = ok

    det = IsolationForestDetector()
    det.fit(train_df, contamination=contamination)
    model_dir = Path(settings.AEROSHIELD_MODEL_DIR)
    model_dir.mkdir(parents=True, exist_ok=True)
    version = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    artifact = model_dir / f"{name}-{version}.joblib"
    det.save(str(artifact))

    ModelVersion.objects.filter(name=name, is_active=True).update(is_active=False)
    mv = ModelVersion.objects.create(
        name=name,
        version=version,
        algorithm="IsolationForest",
        description="Unsupervised anomaly detector trained on baseline (normal) ADS-B observations. Scores are anomaly indicators, not calibrated probabilities.",
        training_dataset_id=dataset_id,
        parameters={"contamination": contamination, "n_estimators": 200, "features": MODEL_FEATURES},
        metrics={"train_rows": len(train_df), "total_rows": len(df)},
        artifact_path=str(artifact),
        is_active=True,
    )
    AuditLog.objects.create(actor=actor, action="model_trained", target_type="ModelVersion", target_id=str(mv.id),
                           details=_clean_json({"name": name, "version": version, "train_rows": len(train_df)}))
    return {"model_version_id": mv.id, "name": name, "version": version, "train_rows": len(train_df), "artifact": str(artifact)}


def train_supervised_random_forest(
    dataset_id: Optional[int] = None,
    *,
    name: str = "aeroshield-rf-supervised",
    actor=None,
    random_state: int = 42,
) -> Dict:
    """Train a supervised Random Forest on recorded dataset labels.

    Requires observations flagged as attacks (original or synthetic labels as
    stored in provenance). A stratified hold-out estimate is computed with a
    temporary model; the saved artifact is then trained on all labelled rows
    for prototype convenience. Hold-out metrics are stored in ModelVersion.
    This is supplementary to the unsupervised Isolation Forest baseline and is
    not a substitute for leakage-aware evaluation on real data.
    """
    from sklearn.model_selection import train_test_split

    qs = _obs_queryset_with_features(dataset_id=dataset_id)
    df = _df_from_obs(qs)
    if df.empty:
        return {"error": "No feature rows available. Run feature extraction first."}

    df = df.copy()
    df["label"] = [_dataset_label(row) for _, row in df.iterrows()]
    counts = df["label"].value_counts().to_dict()
    classes = sorted(counts)
    anomaly_rows = int(len(df) - counts.get(CLASS_NORMAL, 0))
    if len(classes) < 2 or counts.get(CLASS_NORMAL, 0) < 10 or anomaly_rows < 10:
        return {
            "error": (
                "Supervised training requires at least 10 normal and 10 labelled "
                "anomalous observations across at least two classes."
            ),
            "class_counts": {str(k): int(v) for k, v in counts.items()},
        }
    if min(counts.values()) < 2:
        return {
            "error": "Supervised training requires at least 2 observations in every represented class.",
            "class_counts": {str(k): int(v) for k, v in counts.items()},
        }

    holdout_metrics: Dict = {}
    try:
        train_part, test_part = train_test_split(
            df,
            test_size=0.25,
            random_state=random_state,
            stratify=df["label"],
            shuffle=True,
        )
        holdout_model = SupervisedRandomForestDetector(random_state=random_state)
        holdout_model.fit(train_part, label_col="label")
        holdout_preds = holdout_model.predict(test_part)
        y_true = [str(v) for v in test_part["label"].tolist()]
        y_pred = [
            str(p.get("predicted_class") or (CLASS_NORMAL if not p["is_anomaly"] else CLASS_SUSPICIOUS))
            for p in holdout_preds
        ]
        holdout_metrics = evaluate_predictions(y_true, y_pred)
        holdout_metrics["split"] = "stratified_random_75_25"
        holdout_metrics["note"] = (
            "Stratified random hold-out from the same dataset. Observations from the "
            "same aircraft may appear in both sides, so this is not a leakage-free "
            "generalisation estimate for real flight data."
        )
    except Exception as exc:  # pragma: no cover - defensive; final training may still succeed
        holdout_metrics = {"error": str(exc)}

    detector = SupervisedRandomForestDetector(random_state=random_state)
    detector.fit(df, label_col="label")

    model_dir = Path(settings.AEROSHIELD_MODEL_DIR)
    model_dir.mkdir(parents=True, exist_ok=True)
    version = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    artifact = model_dir / f"{name}-{version}.joblib"
    detector.save(str(artifact))

    ModelVersion.objects.filter(name=name, is_active=True).update(is_active=False)
    mv = ModelVersion.objects.create(
        name=name,
        version=version,
        algorithm="RandomForestClassifier",
        description=(
            "Supervised Random Forest trained on recorded dataset labels. Use only "
            "when label provenance is understood (original or explicitly synthetic). "
            "Probabilities are model outputs for triage, not proof of malicious activity."
        ),
        training_dataset_id=dataset_id,
        parameters={
            "n_estimators": 250,
            "class_weight": "balanced",
            "random_state": random_state,
            "features": MODEL_FEATURES,
            "classes": detector.classes_,
        },
        metrics=_clean_json({
            "train_rows": int(len(df)),
            "class_counts": {str(k): int(v) for k, v in counts.items()},
            "holdout_metrics": holdout_metrics,
        }),
        artifact_path=str(artifact),
        is_active=True,
    )
    AuditLog.objects.create(
        actor=actor,
        action="model_trained",
        target_type="ModelVersion",
        target_id=str(mv.id),
        details=_clean_json({
            "name": name,
            "version": version,
            "algorithm": "RandomForestClassifier",
            "train_rows": int(len(df)),
            "class_counts": {str(k): int(v) for k, v in counts.items()},
        }),
    )
    return {
        "model_version_id": mv.id,
        "name": name,
        "version": version,
        "train_rows": int(len(df)),
        "class_counts": {str(k): int(v) for k, v in counts.items()},
        "holdout_metrics": holdout_metrics,
        "artifact": str(artifact),
    }


def run_full_pipeline(
    dataset,
    *,
    model_name: str = "aeroshield-iforest",
    train_if_missing: bool = True,
    force_train: bool = False,
    contamination: float = 0.05,
    actor=None,
    evaluate: bool = False,
) -> Dict:
    """Run feature extraction, optional baseline training, detection, and optional evaluation.

    ``dataset`` may be a DatasetSource instance or an integer dataset ID.
    Returns a JSON-safe summary dictionary suitable for CLI output.
    """
    dataset_id = int(dataset.id if hasattr(dataset, "id") else dataset)
    summary: Dict = {"dataset_id": dataset_id, "model_name": model_name}

    features = run_feature_extraction(dataset_id=dataset_id, actor=actor)
    summary["features"] = features
    if features.get("error"):
        summary["error"] = features["error"]
        return summary

    active = get_active_model(model_name)
    if (force_train or not active) and train_if_missing:
        if model_name == "aeroshield-rf-supervised":
            trained = train_supervised_random_forest(dataset_id=dataset_id, name=model_name, actor=actor)
        else:
            trained = train_isolation_forest(
                dataset_id=dataset_id,
                contamination=contamination,
                name=model_name,
                actor=actor,
            )
        summary["training"] = trained
        if trained.get("error"):
            summary["error"] = trained["error"]
            return summary
    else:
        summary["training"] = {"used_active_model": bool(active)}

    detection = run_detection(dataset_id=dataset_id, model_name=model_name, actor=actor)
    summary["detection"] = detection
    if detection.get("error"):
        summary["error"] = detection["error"]
        return summary

    if evaluate:
        summary["evaluation"] = evaluate_on_dataset(dataset_id, model_name=model_name)
    return summary


def get_active_model(name: str = "aeroshield-iforest") -> Optional[ModelVersion]:
    return ModelVersion.objects.filter(name=name, is_active=True).order_by("-created_at").first()


def load_detector(mv: ModelVersion):
    if mv.algorithm == "IsolationForest":
        return IsolationForestDetector.load(mv.artifact_path)
    if mv.algorithm == "RandomForestClassifier":
        return SupervisedRandomForestDetector.load(mv.artifact_path)
    raise ValueError(f"Unsupported algorithm: {mv.algorithm}")


def run_detection(dataset_id: Optional[int] = None, *, model_name: str = "aeroshield-iforest", actor=None) -> Dict:
    mv = get_active_model(model_name)
    if not mv:
        return {"error": f"No active model named '{model_name}'. Train a model first."}
    det = load_detector(mv)
    qs = _obs_queryset_with_features(dataset_id=dataset_id)
    df = _df_from_obs(qs)
    if df.empty:
        return {"error": "No feature rows available. Run feature extraction first."}

    preds = det.predict(df)
    created_alerts = 0
    created_events = 0
    stale_events_removed = 0
    processed = 0

    # prefetch last N observations per aircraft for persistence
    for i, row in df.reset_index(drop=True).iterrows():
        p = preds[i]
        obs_id = int(row["observation_id"])
        aircraft_id = int(row["aircraft_id"])
        score = float(p["anomaly_score"])
        is_anomaly = bool(p["is_anomaly"])
        predicted_class = p.get("predicted_class")

        # Rule-assisted classification
        rule_class, evidence, uncertainty = classify_threat(row)
        if not is_anomaly:
            final_class = CLASS_NORMAL
        else:
            final_class = predicted_class or rule_class or CLASS_SUSPICIOUS

        # Build explanation
        top_evidence = {k: v for k, v in evidence.items() if k.endswith("_anomaly") and isinstance(v, (int, float)) and v >= 0.3}
        explanation = _build_explanation(row=row, score=score, is_anomaly=is_anomaly, classification=final_class, evidence=evidence)

        # Confidence heuristic (not calibrated)
        conf = float(p.get("confidence") or max(0.35, min(0.95, 0.45 + abs(score - 0.5))))
        if not is_anomaly:
            conf = max(0.4, 1.0 - score)

        mp, _ = ModelPrediction.objects.update_or_create(
            observation_id=obs_id,
            model_version=mv,
            defaults={
                "aircraft_id": aircraft_id,
                "model_name": mv.name,
                "anomaly_score": score,
                "is_anomaly": is_anomaly,
                "predicted_class": final_class,
                "confidence": round(conf, 4),
                "evidence": _clean_json(evidence),
                "explanation": explanation,
            }
        )
        processed += 1

        if is_anomaly:
            # persistence: count recent anomalies for this aircraft from the same model version
            recent_anom = ModelPrediction.objects.filter(
                aircraft_id=aircraft_id,
                model_version=mv,
                is_anomaly=True,
                observation__timestamp__lte=row["timestamp"],
                observation__timestamp__gte=row["timestamp"] - pd.Timedelta(minutes=10),
            ).count()
            persistence_obs = max(1, recent_anom)

            corroborating = sum(1 for k in ["time_gap_anomaly","speed_anomaly","altitude_anomaly","heading_anomaly","jump_anomaly"] if float(evidence.get(k, 0) or 0) >= 0.5)
            has_gap = float(evidence.get("time_gap_anomaly", 0) or 0) >= 0.6
            has_jump = float(evidence.get("jump_anomaly", 0) or 0) >= 0.5
            deviation = max(float(evidence.get("speed_anomaly",0) or 0), float(evidence.get("altitude_anomaly",0) or 0), float(evidence.get("heading_anomaly",0) or 0), float(evidence.get("jump_anomaly",0) or 0))
            op_impact = 0.7 if has_gap else (0.4 if has_jump else 0.2)
            data_quality_reliability = 0.4 if row.get("data_quality_flag") in ("invalid","implausible") else (0.7 if row.get("data_quality_flag") == "duplicate" else 1.0)

            sev = assess_severity(
                deviation_magnitude=deviation,
                anomaly_score=score,
                persistence_observations=persistence_obs,
                trajectory_inconsistency=float(evidence.get("jump_anomaly", 0) or 0),
                corroborating_evidence_count=corroborating,
                expected_evidence_count=4,
                operational_context_impact=op_impact,
                data_quality_reliability=data_quality_reliability,
                prediction_confidence=conf,
                has_correlated_context=False,
            )

            rec = get_recommendation(final_class)
            event, ev_created = AnomalyEvent.objects.update_or_create(
                observation_id=obs_id,
                defaults={
                    "aircraft_id": aircraft_id,
                    "prediction": mp,
                    "classification": _class_to_code(final_class),
                    "title": f"{final_class} - {row['icao24']}",
                    "description": explanation,
                    "evidence": _clean_json(evidence),
                    "confidence": round(conf, 4),
                    "uncertainty_note": uncertainty,
                }
            )
            if ev_created:
                created_events += 1

            SeverityAssessment.objects.update_or_create(
                anomaly_event=event,
                defaults={
                    "severity_level": sev.severity_level,
                    "severity_label": sev.severity_label,
                    "severity_score": sev.severity_score,
                    "main_reason": sev.main_reason,
                    "supporting_factors": _clean_json(sev.supporting_factors),
                    "confidence": sev.confidence,
                    "uncertainty": sev.uncertainty,
                    "recommended_action": sev.recommended_action,
                }
            )

            alert_id = f"ALR-{obs_id:06d}"
            alert, alert_created = SecurityAlert.objects.update_or_create(
                anomaly_event=event,
                defaults={
                    "alert_id": alert_id,
                    "aircraft_id": aircraft_id,
                    "observation_id": obs_id,
                    "title": event.title,
                    "summary": explanation[:500],
                    "threat_category": final_class,
                    "severity_level": sev.severity_level,
                    "severity_label": sev.severity_label,
                    "severity_score": sev.severity_score,
                    "model_name": mv.name,
                    "anomaly_score": score,
                    "confidence": round(conf, 4),
                    "evidence": _clean_json(evidence),
                    "explanation": explanation,
                    "recommended_action": sev.recommended_action + " " + " | ".join(rec.get("actions", [])[:2]),
                }
            )
            if alert_created:
                created_alerts += 1
        else:
            # Reconcile stale outputs from an earlier run. The observation is the
            # unit of analysis, and the current model now considers it normal, so any
            # previous anomaly event/alert for this observation is stale.
            # Severity/alert rows cascade with the event; incidents keep their
            # history but their alert link becomes NULL (SET_NULL) rather than being
            # silently rewritten.
            stale_events = AnomalyEvent.objects.filter(observation_id=obs_id)
            removed, _ = stale_events.delete()
            if removed:
                stale_events_removed += int(removed)

    AuditLog.objects.create(actor=actor, action="detection_run", target_type="ModelVersion", target_id=str(mv.id),
                           details=_clean_json({"dataset_id": dataset_id, "processed": processed, "events": created_events, "alerts": created_alerts, "stale_events_removed": stale_events_removed}))
    return {"processed": processed, "events_created": created_events, "alerts_created": created_alerts, "stale_events_removed": stale_events_removed, "model": mv.name, "version": mv.version}


def _class_to_code(label: str) -> str:
    mapping = {
        "Normal": "normal",
        "Suspicious Behaviour": "suspicious",
        "Possible Spoofing": "spoofing",
        "Possible Replay": "replay",
        "Possible Injection": "injection",
        "Possible Modification": "modification",
        "Possible Data Interruption": "data_interruption",
        "Unclassified Anomaly": "unclassified",
    }
    return mapping.get(label, "unclassified")


def _dataset_label(row) -> str:
    """Map stored dataset flags to the human-readable AeroShield label.

    Used for supervised training/evaluation only. Labels are trusted exactly as
    recorded in dataset provenance (original or synthetic); this helper never
    invents an attack label for an observation that is not flagged.
    """
    try:
        is_attack = bool(row.get("is_simulated_attack"))
    except Exception:
        is_attack = False
    if not is_attack:
        return CLASS_NORMAL
    raw = str(row.get("simulated_attack_type") or "").strip().lower()
    label_map = {
        "spoofing": "Possible Spoofing",
        "possible spoofing": "Possible Spoofing",
        "replay": "Possible Replay",
        "possible replay": "Possible Replay",
        "injection": "Possible Injection",
        "fake injection": "Possible Injection",
        "possible injection": "Possible Injection",
        "modification": "Possible Modification",
        "possible modification": "Possible Modification",
        "data_interruption": "Possible Data Interruption",
        "data interruption": "Possible Data Interruption",
        "gap": "Possible Data Interruption",
        "possible data interruption": "Possible Data Interruption",
        "suspicious": "Suspicious Behaviour",
        "suspicious behaviour": "Suspicious Behaviour",
        "suspicious behavior": "Suspicious Behaviour",
    }
    return label_map.get(raw, CLASS_SUSPICIOUS)


def _build_explanation(*, row, score, is_anomaly, classification, evidence) -> str:
    icao = row.get("icao24", "unknown")
    parts = []
    if not is_anomaly:
        return f"No significant anomaly detected for aircraft {icao}. Observation is within the learned baseline (anomaly score {score:.3f})."
    parts.append(f"Anomalous ADS-B behaviour detected for aircraft {icao} (model anomaly score {score:.3f}, class: {classification}).")
    # evidence-driven statements
    dt = evidence.get("delta_t_seconds")
    if evidence.get("time_gap_anomaly", 0) >= 0.5:
        parts.append(f"Message timing gap was elevated (delta_t={dt}s), indicating possible interruption or stale reporting.")
    if evidence.get("jump_anomaly", 0) >= 0.5:
        parts.append(f"Position jump of ~{evidence.get('position_jump_m', 0):.0f} m was observed (implied speed {evidence.get('implied_speed_mps', 0):.1f} m/s), inconsistent with smooth trajectory.")
    if evidence.get("speed_anomaly", 0) >= 0.5:
        parts.append(f"Speed anomaly indicator was high (reported {evidence.get('reported_speed_mps', 0):.1f} m/s, implied {evidence.get('implied_speed_mps', 0):.1f} m/s).")
    if evidence.get("altitude_anomaly", 0) >= 0.5:
        parts.append(f"Altitude change of ~{evidence.get('altitude_change_m', 0):.0f} m was unusually large for the time step.")
    if evidence.get("heading_anomaly", 0) >= 0.5:
        parts.append(f"Heading changed by ~{evidence.get('heading_change_deg', 0):.1f} degrees, which is inconsistent with expected motion.")
    if row.get("data_quality_flag") in ("invalid", "implausible", "duplicate"):
        parts.append(f"Data quality flag is '{row.get('data_quality_flag')}', so data-quality issues must be considered before concluding malicious activity.")
    parts.append("This is an AI-assisted lead for human investigation, not a confirmed attack.")
    return " ".join(parts)


def evaluate_on_dataset(dataset_id: int, *, model_name: str = "aeroshield-iforest") -> Dict:
    """Evaluate model against dataset labels (is_simulated_attack / simulated_attack_type) if present."""
    mv = get_active_model(model_name)
    if not mv:
        return {"error": f"No active model named '{model_name}'."}
    det = load_detector(mv)
    qs = _obs_queryset_with_features(dataset_id=dataset_id)
    df = _df_from_obs(qs)
    if df.empty:
        return {"error": "No feature rows available."}
    preds = det.predict(df)
    y_true = []
    y_pred = []
    for i, row in df.reset_index(drop=True).iterrows():
        y_true.append(_dataset_label(row))
        p = preds[i]
        if not p["is_anomaly"]:
            y_pred.append(CLASS_NORMAL)
        elif p.get("predicted_class"):
            # Supervised detectors return a direct class prediction.
            y_pred.append(str(p["predicted_class"]))
        else:
            # Unsupervised detectors rely on the evidence-rule classifier.
            rule_class, _, _ = classify_threat(row)
            y_pred.append(rule_class)

    metrics = evaluate_predictions(y_true, y_pred)
    metrics["model"] = mv.name
    metrics["version"] = mv.version
    metrics["dataset_id"] = dataset_id
    metrics["rows"] = len(df)
    metrics["note"] = "Metrics computed on the selected dataset using its labels (original or synthetic as recorded in dataset metadata). Not comparable to OCREN published results."
    return metrics
