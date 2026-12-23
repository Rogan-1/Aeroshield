from __future__ import annotations

import csv
import io
import json
import os
from datetime import timedelta
from pathlib import Path

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q, Max
from django.http import HttpResponse, JsonResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.conf import settings

from .models import (
    DatasetSource, Aircraft, ADSBObservation, ExtractedFeature, ModelVersion,
    ModelPrediction, AnomalyEvent, SeverityAssessment, SecurityAlert,
    SecurityIncident, InvestigationNote, RecoveryRecord, AuditLog,
)
# Pipeline/service imports are intentionally lazy inside view functions so
# Django can import URL config and render non-pipeline pages even when optional
# ML/data dependencies are unavailable in a restricted runtime.
from aeroshield.recommendations import get_recommendation, AEROSHIELD_CONTROLS, EXTERNAL_RECOMMENDATIONS


def _audit(request, action, target_type="", target_id="", details=None):
    AuditLog.objects.create(
        actor=request.user if request.user.is_authenticated else None,
        action=action, target_type=target_type, target_id=str(target_id), details=details or {}
    )


@login_required
def dashboard(request):
    obs_count = ADSBObservation.objects.count()
    aircraft_count = Aircraft.objects.count()
    alert_count = SecurityAlert.objects.count()
    anomaly_count = AnomalyEvent.objects.count()
    normal_count = max(obs_count - anomaly_count, 0)
    critical = SecurityAlert.objects.filter(severity_level=5).count()
    high = SecurityAlert.objects.filter(severity_level=4).count()
    medium = SecurityAlert.objects.filter(severity_level=3).count()
    low = SecurityAlert.objects.filter(severity_level__lte=2, severity_level__gte=1).count()
    unreviewed = SecurityAlert.objects.filter(status="new").count()
    recent_alerts = SecurityAlert.objects.select_related("aircraft", "observation").order_by("-created_at")[:8]
    recent_incidents = SecurityIncident.objects.select_related("aircraft").order_by("-created_at")[:5]
    severity_dist = list(SecurityAlert.objects.values("severity_label").annotate(count=Count("id")).order_by("-count"))
    threat_dist = list(SecurityAlert.objects.values("threat_category").annotate(count=Count("id")).order_by("-count"))
    datasets = DatasetSource.objects.count()
    model = ModelVersion.objects.filter(is_active=True).order_by("-created_at").first()
    context = {
        "page_title": "Overview",
        "obs_count": obs_count,
        "aircraft_count": aircraft_count,
        "alert_count": alert_count,
        "anomaly_count": anomaly_count,
        "normal_count": normal_count,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "unreviewed": unreviewed,
        "recent_alerts": recent_alerts,
        "recent_incidents": recent_incidents,
        "severity_dist_json": json.dumps(severity_dist),
        "threat_dist_json": json.dumps(threat_dist),
        "datasets": datasets,
        "active_model": model,
    }
    return render(request, "core/dashboard.html", context)


@login_required
def aircraft_monitoring(request):
    q = (request.GET.get("q") or "").strip()
    aircraft_qs = Aircraft.objects.all().order_by("-last_seen")
    if q:
        aircraft_qs = aircraft_qs.filter(Q(icao24__icontains=q) | Q(callsign__icontains=q))
    aircraft_qs = aircraft_qs.annotate(
        alert_count=Count("alerts", distinct=True),
        anomaly_count=Count("anomaly_events", distinct=True),
    )
    aircraft = list(aircraft_qs[:200])
    # map data
    map_points = []
    for a in Aircraft.objects.exclude(last_latitude__isnull=True).exclude(last_longitude__isnull=True)[:500]:
        map_points.append({
            "icao24": a.icao24, "callsign": a.callsign, "lat": a.last_latitude, "lon": a.last_longitude,
            "alt": a.last_altitude, "velocity": a.last_velocity, "heading": a.last_heading,
            "alerts": a.alerts.count(), "id": a.id,
        })
    return render(request, "core/aircraft_monitoring.html", {
        "page_title": "Aircraft Monitoring",
        "aircraft": aircraft,
        "map_points_json": json.dumps(map_points),
        "q": q,
    })


@login_required
def aircraft_detail(request, pk):
    ac = get_object_or_404(Aircraft, pk=pk)
    observations = ac.observations.order_by("-timestamp")[:200]
    alerts = ac.alerts.select_related("observation").order_by("-created_at")[:100]
    anomalies = ac.anomaly_events.select_related("severity", "observation").order_by("-created_at")[:100]
    # track for map
    track = list(ac.observations.order_by("timestamp").values("timestamp", "latitude", "longitude", "baro_altitude", "velocity", "heading")[:1000])
    for p in track:
        p["timestamp"] = p["timestamp"].isoformat() if p["timestamp"] else None
    anomaly_points = []
    for ev in ac.anomaly_events.select_related("observation").order_by("-created_at")[:200]:
        o = ev.observation
        if o.latitude is not None and o.longitude is not None:
            anomaly_points.append({
                "lat": o.latitude, "lon": o.longitude, "title": ev.title,
                "classification": ev.get_classification_display(), "timestamp": o.timestamp.isoformat(),
            })
    return render(request, "core/aircraft_detail.html", {
        "page_title": f"Aircraft {ac}",
        "aircraft": ac,
        "observations": observations,
        "alerts": alerts,
        "anomalies": anomalies,
        "track_json": json.dumps(track),
        "anomaly_points_json": json.dumps(anomaly_points),
    })


@login_required
def data_management(request):
    datasets = DatasetSource.objects.annotate(obs_count=Count("observations")).order_by("-created_at")
    return render(request, "core/data_management.html", {
        "page_title": "ADS-B Data",
        "datasets": datasets,
        "max_upload_mb": settings.AEROSHIELD_UPLOAD_MAX_BYTES // (1024 * 1024),
    })


@login_required
@require_POST
def upload_dataset(request):
    f = request.FILES.get("dataset_file")
    name = (request.POST.get("name") or "").strip() or (f.name if f else "Uploaded dataset")
    original_source = (request.POST.get("original_source") or "User upload").strip()
    kind = request.POST.get("kind") or "simulated"
    description = (request.POST.get("description") or "").strip()
    source_url = (request.POST.get("source_url") or "").strip()
    license_notes = (request.POST.get("license_notes") or "").strip()
    attack_labels_synthetic = request.POST.get("attack_labels_synthetic") == "on"
    attack_labels_original = request.POST.get("attack_labels_original") == "on"

    if not f:
        messages.error(request, "No file selected.")
        return redirect("data_management")
    ext = Path(f.name).suffix.lower()
    if ext not in settings.AEROSHIELD_ALLOWED_UPLOAD_EXTENSIONS:
        messages.error(request, f"Unsupported file type '{ext}'. Allowed: CSV, JSON.")
        return redirect("data_management")
    if f.size > settings.AEROSHIELD_UPLOAD_MAX_BYTES:
        messages.error(request, "File too large.")
        return redirect("data_management")

    upload_dir = Path(settings.MEDIA_ROOT) / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / f"{timezone.now().strftime('%Y%m%d%H%M%S')}_{Path(f.name).name}"
    with open(dest, "wb") as out:
        for chunk in f.chunks():
            out.write(chunk)

    try:
        from .services.pipeline import import_dataset

        ds, result = import_dataset(
            file_path=str(dest), name=name, original_source=original_source, kind=kind,
            description=description, source_url=source_url, license_notes=license_notes,
            attack_labels_synthetic=attack_labels_synthetic, attack_labels_original=attack_labels_original,
            actor=request.user,
        )
    except Exception as e:
        messages.error(request, f"Import failed: {e}")
        return redirect("data_management")

    if ds is None:
        report = result.get("report", {})
        messages.error(request, f"Import blocked: {result.get('error')}. Missing: {report.get('columns_missing_required')}")
        return redirect("data_management")

    report = result.get("report", {})
    messages.success(request, f"Dataset '{ds.name}' imported: {result.get('stored_rows', 0)} rows stored. Valid: {report.get('valid_rows', 0)}, Invalid: {report.get('invalid_rows', 0)}, Duplicates: {report.get('duplicate_rows', 0)}.")
    if report.get("issue_count"):
        messages.warning(request, f"Validation reported {report.get('issue_count')} issue(s). Invalid/implausible rows are kept but flagged; they are not treated as attacks.")
    return redirect("data_management")


@login_required
@require_POST
def generate_demo_data(request):
    """Generate a small synthetic ADS-B dataset for offline demo."""
    from .services.demo_data import generate_demo_dataset
    try:
        ds = generate_demo_dataset(actor=request.user)
        messages.success(request, f"Demo dataset '{ds.name}' generated ({ds.row_count} observations). All observations are simulated and labelled for testing only.")
    except Exception as e:
        messages.error(request, f"Demo generation failed: {e}")
    return redirect("data_management")


@login_required
@require_POST
def run_pipeline(request, pk):
    from .services.pipeline import run_full_pipeline

    ds = get_object_or_404(DatasetSource, pk=pk)
    summary = run_full_pipeline(ds, actor=request.user)
    if summary.get("error"):
        messages.error(request, f"Pipeline failed for '{ds.name}': {summary['error']}")
        return redirect("data_management")

    training = summary.get("training") or {}
    if training.get("model_version_id"):
        messages.info(
            request,
            f"Trained model {training.get('name')} v{training.get('version')} on {training.get('train_rows')} baseline rows.",
        )

    feat = summary.get("features") or {}
    det = summary.get("detection") or {}
    stale = det.get("stale_events_removed", 0)
    stale_msg = f", stale alerts reconciled ({stale})" if stale else ""
    messages.success(
        request,
        (
            f"Pipeline complete for '{ds.name}': features extracted ({feat.get('rows', 0)} rows), "
            f"detections processed ({det.get('processed', 0)}), alerts created ({det.get('alerts_created', 0)}){stale_msg}."
        ),
    )
    _audit(request, "pipeline_run", "DatasetSource", ds.id, summary)
    return redirect("anomaly_detection")


@login_required
def anomaly_detection(request):
    predictions = ModelPrediction.objects.select_related("aircraft", "observation", "model_version").order_by("-created_at")[:300]
    events = AnomalyEvent.objects.select_related("aircraft", "observation", "severity").order_by("-created_at")[:200]
    model = ModelVersion.objects.filter(is_active=True).order_by("-created_at").first()
    # simple eval if any labelled dataset exists
    eval_result = None
    labelled = DatasetSource.objects.filter(attack_labels_synthetic=True).order_by("-created_at").first()
    if labelled and model:
        try:
            from .services.pipeline import evaluate_on_dataset

            eval_result = evaluate_on_dataset(labelled.id, model_name=model.name)
        except Exception:
            eval_result = None
    return render(request, "core/anomaly_detection.html", {
        "page_title": "Anomaly Detection",
        "predictions": predictions,
        "events": events,
        "active_model": model,
        "eval_result": eval_result,
        "eval_result_json": json.dumps(eval_result) if eval_result else None,
    })


@login_required
def threat_intelligence(request):
    # aggregate by classification
    counts = list(AnomalyEvent.objects.values("classification").annotate(count=Count("id")).order_by("-count"))
    for c in counts:
        code = c["classification"]
        label_map = dict(AnomalyEvent.CLASS_CHOICES)
        c["label"] = label_map.get(code, code)
        c["recommendation"] = get_recommendation(code)
    recent = AnomalyEvent.objects.select_related("aircraft", "observation", "severity").order_by("-created_at")[:100]
    return render(request, "core/threat_intelligence.html", {
        "page_title": "Threat Intelligence",
        "counts": counts,
        "counts_json": json.dumps([{ "label": c["label"], "count": c["count"]} for c in counts]),
        "recent": recent,
        "aeroshield_controls": AEROSHIELD_CONTROLS,
        "external_recommendations": EXTERNAL_RECOMMENDATIONS,
    })


@login_required
def severity_analysis(request):
    assessments = SeverityAssessment.objects.select_related("anomaly_event", "anomaly_event__aircraft", "anomaly_event__observation").order_by("-severity_score", "-created_at")[:300]
    dist = list(SecurityAlert.objects.values("severity_label", "severity_level").annotate(count=Count("id")).order_by("-severity_level"))
    return render(request, "core/severity_analysis.html", {
        "page_title": "Severity Analysis",
        "assessments": assessments,
        "dist_json": json.dumps(dist),
    })


@login_required
def alerts_list(request):
    status = request.GET.get("status")
    severity = request.GET.get("severity")
    qs = SecurityAlert.objects.select_related("aircraft", "observation").order_by("-created_at")
    if status:
        qs = qs.filter(status=status)
    if severity:
        qs = qs.filter(severity_level=severity)
    alerts = qs[:500]
    return render(request, "core/alerts.html", {
        "page_title": "Security Alerts",
        "alerts": alerts,
        "status_filter": status or "",
        "severity_filter": severity or "",
        "status_choices": SecurityAlert.STATUS_CHOICES,
    })


@login_required
def alert_detail(request, alert_id):
    alert = get_object_or_404(SecurityAlert.objects.select_related("aircraft", "observation", "anomaly_event", "anomaly_event__severity"), alert_id=alert_id)
    related = SecurityAlert.objects.filter(aircraft=alert.aircraft).exclude(id=alert.id).order_by("-created_at")[:10]
    rec = get_recommendation(alert.threat_category)
    return render(request, "core/alert_detail.html", {
        "page_title": f"Alert {alert.alert_id}",
        "alert": alert,
        "related": related,
        "recommendation": rec,
        "status_choices": SecurityAlert.STATUS_CHOICES,
    })


@login_required
@require_POST
def update_alert_status(request, alert_id):
    alert = get_object_or_404(SecurityAlert, alert_id=alert_id)
    new_status = request.POST.get("status")
    valid = {c[0] for c in SecurityAlert.STATUS_CHOICES}
    if new_status in valid:
        old = alert.status
        alert.status = new_status
        if new_status == "acknowledged" and not alert.assigned_to:
            alert.assigned_to = request.user
        alert.save()
        _audit(request, "alert_status_changed", "SecurityAlert", alert.alert_id, {"from": old, "to": new_status})
        messages.success(request, f"Alert {alert.alert_id} status updated to {new_status}.")
    else:
        messages.error(request, "Invalid status.")
    return redirect("alert_detail", alert_id=alert.alert_id)


@login_required
def incidents_list(request):
    incidents = SecurityIncident.objects.select_related("aircraft", "alert", "assigned_to").order_by("-created_at")[:300]
    return render(request, "core/incidents.html", {"page_title": "Incident Management", "incidents": incidents})


@login_required
@require_POST
def create_incident_from_alert(request, alert_id):
    alert = get_object_or_404(SecurityAlert, alert_id=alert_id)
    existing = SecurityIncident.objects.filter(alert=alert).first()
    if existing:
        messages.info(request, f"Incident {existing.incident_id} already exists for this alert.")
        return redirect("incident_detail", incident_id=existing.incident_id)
    incident_id = f"INC-{alert.id:06d}"
    rec = get_recommendation(alert.threat_category)
    incident = SecurityIncident.objects.create(
        incident_id=incident_id,
        alert=alert,
        aircraft=alert.aircraft,
        title=alert.title,
        status="open",
        severity_level=alert.severity_level,
        severity_label=alert.severity_label,
        summary=alert.summary,
        preventive_recommendations="\n".join(rec.get("actions", [])),
        opened_by=request.user,
        assigned_to=request.user,
    )
    _audit(request, "incident_created", "SecurityIncident", incident.incident_id, {"alert": alert.alert_id})
    messages.success(request, f"Incident {incident.incident_id} created.")
    return redirect("incident_detail", incident_id=incident.incident_id)


@login_required
def incident_detail(request, incident_id):
    incident = get_object_or_404(SecurityIncident.objects.select_related("aircraft", "alert", "alert__observation", "assigned_to", "opened_by"), incident_id=incident_id)
    notes = incident.notes.select_related("author").all()
    return render(request, "core/incident_detail.html", {
        "page_title": f"Incident {incident.incident_id}",
        "incident": incident,
        "notes": notes,
        "status_choices": SecurityIncident.STATUS_CHOICES,
    })


@login_required
@require_POST
def add_incident_note(request, incident_id):
    incident = get_object_or_404(SecurityIncident, incident_id=incident_id)
    note = (request.POST.get("note") or "").strip()
    if not note:
        messages.error(request, "Note cannot be empty.")
        return redirect("incident_detail", incident_id=incident.incident_id)
    InvestigationNote.objects.create(incident=incident, author=request.user, note=note)
    _audit(request, "incident_note_added", "SecurityIncident", incident.incident_id)
    messages.success(request, "Investigation note added.")
    return redirect("incident_detail", incident_id=incident.incident_id)


@login_required
@require_POST
def update_incident_status(request, incident_id):
    incident = get_object_or_404(SecurityIncident, incident_id=incident_id)
    new_status = request.POST.get("status")
    valid = {c[0] for c in SecurityIncident.STATUS_CHOICES}
    if new_status in valid:
        old = incident.status
        incident.status = new_status
        if new_status == "closed":
            incident.closed_at = timezone.now()
        if new_status in ("investigating", "open") and not incident.assigned_to:
            incident.assigned_to = request.user
        incident.save()
        # sync alert status where sensible
        if incident.alert:
            if new_status == "false_positive":
                incident.alert.status = "false_positive"
                incident.alert.save()
            elif new_status in ("investigating",):
                incident.alert.status = "investigating"
                incident.alert.save()
            elif new_status in ("resolved", "closed"):
                incident.alert.status = "resolved"
                incident.alert.save()
        _audit(request, "incident_status_changed", "SecurityIncident", incident.incident_id, {"from": old, "to": new_status})
        messages.success(request, f"Incident status updated to {new_status}.")
    else:
        messages.error(request, "Invalid status.")
    return redirect("incident_detail", incident_id=incident.incident_id)

@login_required
def trajectory_recovery(request):
    aircraft = Aircraft.objects.annotate(obs_count=Count("observations"), recovery_count=Count("recoveries")).order_by("-last_seen")[:200]
    recoveries = RecoveryRecord.objects.select_related("aircraft", "observation").order_by("-created_at")[:100]
    return render(request, "core/recovery.html", {
        "page_title": "Trajectory Recovery",
        "aircraft": aircraft,
        "recoveries": recoveries,
    })


@login_required
@require_POST
def run_recovery(request, aircraft_id):
    ac = get_object_or_404(Aircraft, pk=aircraft_id)
    # Simple NARX-inspired baseline: use MLPRegressor on lagged lat/lon/alt to predict next point for gaps/anomalies.
    # This is a lightweight prototype (documented as simplified). Original data is NEVER overwritten.
    import numpy as np
    from sklearn.neural_network import MLPRegressor
    obs = list(ac.observations.order_by("timestamp").values("id", "timestamp", "latitude", "longitude", "baro_altitude", "velocity", "heading"))
    if len(obs) < 10:
        messages.error(request, "Not enough observations to run recovery (need at least 10).")
        return redirect("trajectory_recovery")
    # build supervised rows from consecutive points
    rows = []
    for i in range(2, len(obs)):
        o0, o1, o2 = obs[i-2], obs[i-1], obs[i]
        if None in (o0["latitude"], o0["longitude"], o1["latitude"], o1["longitude"], o2["latitude"], o2["longitude"]):
            continue
        rows.append({
            "x": [o0["latitude"], o0["longitude"], o0["baro_altitude"] or 0, o1["latitude"], o1["longitude"], o1["baro_altitude"] or 0, (o1["velocity"] or 0), (o1["heading"] or 0)],
            "y": [o2["latitude"], o2["longitude"], o2["baro_altitude"] or 0],
            "target_obs_id": o2["id"],
            "orig": {"latitude": o2["latitude"], "longitude": o2["longitude"], "baro_altitude": o2["baro_altitude"]},
            "prev": o1,
        })
    if len(rows) < 6:
        messages.error(request, "Not enough valid coordinate rows for recovery model.")
        return redirect("trajectory_recovery")
    X = np.array([r["x"] for r in rows])
    Y = np.array([r["y"] for r in rows])
    # train on all but last 20% (or last 2) as a simple holdout
    split = max(4, int(len(rows) * 0.8))
    model = MLPRegressor(hidden_layer_sizes=(32, 16), activation="relu", max_iter=500, random_state=42)
    model.fit(X[:split], Y[:split])
    # predict on rows that were flagged as anomaly/jump or last few points
    # choose targets: observations with anomaly events or large jumps
    anomaly_obs_ids = set(AnomalyEvent.objects.filter(aircraft=ac).values_list("observation_id", flat=True))
    candidates = [r for r in rows[split:]] + [r for r in rows[:split] if r["target_obs_id"] in anomaly_obs_ids]
    # de-dup
    seen = set()
    cand2 = []
    for r in candidates:
        if r["target_obs_id"] in seen: continue
        seen.add(r["target_obs_id"]); cand2.append(r)
    candidates = cand2[:20]
    if not candidates:
        candidates = rows[-5:]
    created = 0
    for r in candidates:
        pred = model.predict(np.array([r["x"]]))[0]
        orig = r["orig"]
        reconstructed = {
            "latitude": round(float(pred[0]), 6),
            "longitude": round(float(pred[1]), 6),
            "baro_altitude": round(float(pred[2]), 2),
        }
        # confidence based on distance between predicted and original (closer = higher confidence in baseline; but we also flag deviation)
        dist_deg = ((orig["latitude"] - reconstructed["latitude"])**2 + (orig["longitude"] - reconstructed["longitude"])**2) ** 0.5
        # heuristic confidence: higher when model is stable; cap
        conf = max(0.2, min(0.95, 1.0 - (dist_deg * 10)))
        RecoveryRecord.objects.create(
            aircraft=ac,
            observation_id=r["target_obs_id"],
            method="NARX-inspired MLPRegressor (simplified prototype, 2-step lag inputs)",
            original_values=orig,
            reconstructed_values=reconstructed,
            confidence=round(conf, 3),
            notes=(
                "Prototype trajectory reconstruction for analyst comparison. Original observation preserved; "
                "reconstructed value is NOT verified truth. Method is a simplified lag-based neural regressor inspired by NARX concepts."
            ),
            is_applied=False,
        )
        created += 1
    _audit(request, "trajectory_recovery_run", "Aircraft", ac.id, {"created": created})
    messages.success(request, f"Recovery prototype generated {created} reconstructed point(s) for {ac.icao24}. Original observations were not modified.")
    return redirect("trajectory_recovery")


@login_required
def analytics(request):
    total_obs = ADSBObservation.objects.count()
    total_alerts = SecurityAlert.objects.count()
    total_anomalies = AnomalyEvent.objects.count()
    total_aircraft = Aircraft.objects.count()
    datasets = DatasetSource.objects.all().order_by("-created_at")
    models = ModelVersion.objects.all().order_by("-created_at")[:10]
    # trend by day
    from django.db.models.functions import TruncDate
    trend = list(
        SecurityAlert.objects.annotate(day=TruncDate("created_at"))
        .values("day").annotate(count=Count("id")).order_by("day")
    )
    for t in trend:
        t["day"] = t["day"].isoformat() if t["day"] else None
    severity_trend = list(SecurityAlert.objects.values("severity_label").annotate(count=Count("id")))
    class_dist = list(AnomalyEvent.objects.values("classification").annotate(count=Count("id")))
    return render(request, "core/analytics.html", {
        "page_title": "Analytics",
        "total_obs": total_obs,
        "total_alerts": total_alerts,
        "total_anomalies": total_anomalies,
        "total_aircraft": total_aircraft,
        "datasets": datasets,
        "models": models,
        "trend_json": json.dumps(trend),
        "severity_trend_json": json.dumps(severity_trend),
        "class_dist_json": json.dumps(class_dist),
    })


@login_required
def reports(request):
    incidents = SecurityIncident.objects.select_related("aircraft", "alert").order_by("-created_at")[:200]
    return render(request, "core/reports.html", {"page_title": "Reports", "incidents": incidents})


def _incident_report_rows(incident: SecurityIncident):
    alert = incident.alert
    obs = alert.observation if alert else None
    return {
        "incident_id": incident.incident_id,
        "aircraft_icao24": incident.aircraft.icao24,
        "aircraft_callsign": incident.aircraft.callsign,
        "detection_timestamp": obs.timestamp.isoformat() if obs and obs.timestamp else "",
        "threat_category": alert.threat_category if alert else "",
        "severity_level": incident.severity_label,
        "severity_score": alert.severity_score if alert else "",
        "anomaly_score": alert.anomaly_score if alert else "",
        "supporting_evidence": json.dumps(alert.evidence if alert else {}, ensure_ascii=False),
        "explanation": alert.explanation if alert else "",
        "recommended_preventive_measures": incident.preventive_recommendations,
        "investigation_notes": " | ".join([n.note for n in incident.notes.all()]),
        "final_status": incident.status,
        "summary": incident.summary,
    }


@login_required
def export_incident_csv(request, incident_id):
    incident = get_object_or_404(SecurityIncident, incident_id=incident_id)
    row = _incident_report_rows(incident)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(row.keys()))
    writer.writeheader()
    writer.writerow(row)
    resp = HttpResponse(buf.getvalue(), content_type="text/csv")
    resp["Content-Disposition"] = f'attachment; filename="{incident.incident_id}_report.csv"'
    _audit(request, "incident_export_csv", "SecurityIncident", incident.incident_id)
    return resp


@login_required
def export_incident_pdf(request, incident_id):
    incident = get_object_or_404(SecurityIncident, incident_id=incident_id)
    row = _incident_report_rows(incident)
    # Minimal PDF using reportlab if available; otherwise return a printable HTML as fallback.
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, ListFlowable, ListItem
        from reportlab.lib import colors
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        story = []
        story.append(Paragraph(f"AEROSHIELD Security Incident Report", styles["Title"]))
        story.append(Paragraph(f"Incident: {row['incident_id']} | Status: {row['final_status']}", styles["Heading2"]))
        story.append(Spacer(1, 8))
        data = [
            ["Aircraft", f"{row['aircraft_icao24']} ({row['aircraft_callsign']})"],
            ["Detection Timestamp", row["detection_timestamp"]],
            ["Threat Category", row["threat_category"]],
            ["Severity", f"{row['severity_level']} (score: {row['severity_score']})"],
            ["Anomaly Score", str(row["anomaly_score"])],
            ["Final Status", row["final_status"]],
        ]
        t = Table(data, colWidths=[160, 340])
        t.setStyle(TableStyle([("BACKGROUND", (0,0), (0,-1), colors.HexColor("#eef3f8")), ("GRID", (0,0), (-1,-1), 0.5, colors.grey), ("VALIGN","TOP","TOP"), ("PADDING",(0,0),(-1,-1),6)]))
        story.append(t)
        story.append(Spacer(1, 10))
        story.append(Paragraph("Explanation", styles["Heading3"]))
        story.append(Paragraph((row["explanation"] or "-").replace("<","&lt;").replace(">","&gt;"), styles["BodyText"]))
        story.append(Spacer(1, 8))
        story.append(Paragraph("Supporting Evidence (JSON)", styles["Heading3"]))
        story.append(Paragraph((row["supporting_evidence"] or "{}")[:4000].replace("<","&lt;"), styles["BodyText"]))
        story.append(Spacer(1, 8))
        story.append(Paragraph("Recommended Preventive Measures", styles["Heading3"]))
        story.append(Paragraph((row["recommended_preventive_measures"] or "-").replace("\n","<br/>").replace("<","&lt;"), styles["BodyText"]))
        story.append(Spacer(1, 8))
        story.append(Paragraph("Investigation Notes", styles["Heading3"]))
        story.append(Paragraph((row["investigation_notes"] or "-").replace("<","&lt;"), styles["BodyText"]))
        story.append(Spacer(1, 8))
        story.append(Paragraph("<i>AeroShield is a decision-support prototype. Outputs require human review. No automatic operational actions are taken.</i>", styles["Italic"]))
        doc.build(story)
        resp = HttpResponse(buf.getvalue(), content_type="application/pdf")
        resp["Content-Disposition"] = f'attachment; filename="{incident.incident_id}_report.pdf"'
        _audit(request, "incident_export_pdf", "SecurityIncident", incident.incident_id)
        return resp
    except Exception:
        # Fallback: printable HTML
        html = render(request, "core/report_print.html", {"incident": incident, "row": row})
        _audit(request, "incident_export_pdf_fallback_html", "SecurityIncident", incident.incident_id)
        return html


@login_required
def settings_view(request):
    model = ModelVersion.objects.filter(is_active=True).order_by("-created_at").first()
    models = ModelVersion.objects.all().order_by("-created_at")[:20]
    return render(request, "core/settings.html", {
        "page_title": "Settings",
        "active_model": model,
        "models": models,
        "aeroshield_controls": AEROSHIELD_CONTROLS,
        "external_recommendations": EXTERNAL_RECOMMENDATIONS,
    })


@login_required
def api_aircraft_map(request):
    points = []
    for a in Aircraft.objects.exclude(last_latitude__isnull=True).exclude(last_longitude__isnull=True)[:500]:
        points.append({
            "id": a.id, "icao24": a.icao24, "callsign": a.callsign,
            "lat": a.last_latitude, "lon": a.last_longitude,
            "alt": a.last_altitude, "velocity": a.last_velocity, "heading": a.last_heading,
            "alerts": a.alerts.count(),
            "anomalies": a.anomaly_events.count(),
        })
    return JsonResponse({"points": points})


@login_required
def api_alert_trend(request):
    from django.db.models.functions import TruncDate
    trend = list(
        SecurityAlert.objects.annotate(day=TruncDate("created_at"))
        .values("day").annotate(count=Count("id")).order_by("day")
    )
    for t in trend:
        t["day"] = t["day"].isoformat() if t["day"] else None
    return JsonResponse({"trend": trend})
