from django.db import models
from django.conf import settings
from django.utils import timezone


class DatasetSource(models.Model):
    KIND_CHOICES = [("real", "Real"), ("simulated", "Simulated"), ("mixed", "Mixed")]
    name = models.CharField(max_length=200)
    original_source = models.CharField(max_length=500, help_text="Origin (e.g., OpenSky export, synthetic generator)")
    source_url = models.URLField(blank=True)
    download_date = models.DateField(null=True, blank=True)
    description = models.TextField(blank=True)
    field_description = models.JSONField(default=dict, blank=True)
    processing_history = models.JSONField(default=list, blank=True)
    kind = models.CharField(max_length=20, choices=KIND_CHOICES, default="simulated")
    attack_labels_original = models.BooleanField(default=False)
    attack_labels_synthetic = models.BooleanField(default=False)
    license_notes = models.TextField(blank=True)
    file_name = models.CharField(max_length=255, blank=True)
    row_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.kind})"


class Aircraft(models.Model):
    icao24 = models.CharField(max_length=16, unique=True, db_index=True)
    callsign = models.CharField(max_length=32, blank=True)
    first_seen = models.DateTimeField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    last_latitude = models.FloatField(null=True, blank=True)
    last_longitude = models.FloatField(null=True, blank=True)
    last_altitude = models.FloatField(null=True, blank=True)
    last_velocity = models.FloatField(null=True, blank=True)
    last_heading = models.FloatField(null=True, blank=True)
    observation_count = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["icao24"]

    def __str__(self):
        return self.callsign.strip() or self.icao24


class FlightSession(models.Model):
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="sessions")
    dataset = models.ForeignKey(DatasetSource, on_delete=models.SET_NULL, null=True, blank=True, related_name="sessions")
    session_key = models.CharField(max_length=128, db_index=True)
    start_time = models.DateTimeField(null=True, blank=True)
    end_time = models.DateTimeField(null=True, blank=True)
    point_count = models.PositiveIntegerField(default=0)
    is_simulated = models.BooleanField(default=False)
    notes = models.TextField(blank=True)

    class Meta:
        ordering = ["-start_time"]

    def __str__(self):
        return f"{self.aircraft.icao24} {self.session_key}"


class ADSBObservation(models.Model):
    QUALITY_CHOICES = [("ok", "OK"), ("duplicate", "Duplicate"), ("invalid", "Invalid"), ("implausible", "Implausible")]
    dataset = models.ForeignKey(DatasetSource, on_delete=models.SET_NULL, null=True, blank=True, related_name="observations")
    session = models.ForeignKey(FlightSession, on_delete=models.SET_NULL, null=True, blank=True, related_name="observations")
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="observations")
    timestamp = models.DateTimeField(db_index=True)
    callsign = models.CharField(max_length=32, blank=True)
    latitude = models.FloatField(null=True, blank=True)
    longitude = models.FloatField(null=True, blank=True)
    baro_altitude = models.FloatField(null=True, blank=True)
    geo_altitude = models.FloatField(null=True, blank=True)
    velocity = models.FloatField(null=True, blank=True)
    heading = models.FloatField(null=True, blank=True)
    vertical_rate = models.FloatField(null=True, blank=True)
    on_ground = models.BooleanField(null=True, blank=True)
    squawk = models.CharField(max_length=16, blank=True)
    source = models.CharField(max_length=64, blank=True)
    raw_payload = models.JSONField(default=dict, blank=True)
    data_quality_flag = models.CharField(max_length=20, choices=QUALITY_CHOICES, default="ok")
    is_simulated_attack = models.BooleanField(default=False)
    simulated_attack_type = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["aircraft", "timestamp"]),
            models.Index(fields=["dataset", "timestamp"]),
            models.Index(fields=["data_quality_flag"]),
        ]

    def __str__(self):
        return f"{self.aircraft.icao24}@{self.timestamp:%Y-%m-%d %H:%M:%S}"


class FlightContext(models.Model):
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="contexts")
    dataset = models.ForeignKey(DatasetSource, on_delete=models.SET_NULL, null=True, blank=True)
    context_type = models.CharField(max_length=64, default="baseline")  # baseline, route, plan
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    payload = models.JSONField(default=dict, blank=True)
    is_reliable = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.aircraft.icao24} {self.context_type}"


class ExtractedFeature(models.Model):
    observation = models.OneToOneField(ADSBObservation, on_delete=models.CASCADE, related_name="features")
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="features")
    delta_t_seconds = models.FloatField(null=True, blank=True)
    distance_m = models.FloatField(null=True, blank=True)
    ground_speed_mps = models.FloatField(null=True, blank=True)
    acceleration_mps2 = models.FloatField(null=True, blank=True)
    heading_change_deg = models.FloatField(null=True, blank=True)
    altitude_change_m = models.FloatField(null=True, blank=True)
    vertical_rate_mps = models.FloatField(null=True, blank=True)
    position_jump_m = models.FloatField(null=True, blank=True)
    implied_speed_mps = models.FloatField(null=True, blank=True)
    time_gap_anomaly = models.FloatField(default=0.0)
    speed_anomaly = models.FloatField(default=0.0)
    altitude_anomaly = models.FloatField(default=0.0)
    heading_anomaly = models.FloatField(default=0.0)
    jump_anomaly = models.FloatField(default=0.0)
    feature_vector = models.JSONField(default=dict, blank=True)
    baseline_distance = models.FloatField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class ModelVersion(models.Model):
    name = models.CharField(max_length=100)
    version = models.CharField(max_length=50)
    algorithm = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    training_dataset = models.ForeignKey(DatasetSource, on_delete=models.SET_NULL, null=True, blank=True)
    parameters = models.JSONField(default=dict, blank=True)
    metrics = models.JSONField(default=dict, blank=True)
    artifact_path = models.CharField(max_length=500, blank=True)
    is_active = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        unique_together = ("name", "version")

    def __str__(self):
        return f"{self.name} v{self.version}"


class ModelPrediction(models.Model):
    observation = models.ForeignKey(ADSBObservation, on_delete=models.CASCADE, related_name="predictions")
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="predictions")
    model_version = models.ForeignKey(ModelVersion, on_delete=models.SET_NULL, null=True, blank=True)
    model_name = models.CharField(max_length=100)
    anomaly_score = models.FloatField(default=0.0)
    is_anomaly = models.BooleanField(default=False)
    predicted_class = models.CharField(max_length=64, default="Normal")
    confidence = models.FloatField(null=True, blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    explanation = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["aircraft", "created_at"]), models.Index(fields=["is_anomaly"])]


class AnomalyEvent(models.Model):
    CLASS_CHOICES = [
        ("normal", "Normal"),
        ("suspicious", "Suspicious Behaviour"),
        ("spoofing", "Possible Spoofing"),
        ("replay", "Possible Replay"),
        ("injection", "Possible Injection"),
        ("modification", "Possible Modification"),
        ("data_interruption", "Possible Data Interruption"),
        ("unclassified", "Unclassified Anomaly"),
    ]
    observation = models.ForeignKey(ADSBObservation, on_delete=models.CASCADE, related_name="anomaly_events")
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="anomaly_events")
    prediction = models.ForeignKey(ModelPrediction, on_delete=models.SET_NULL, null=True, blank=True, related_name="anomaly_events")
    classification = models.CharField(max_length=32, choices=CLASS_CHOICES, default="suspicious")
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    confidence = models.FloatField(default=0.0)
    uncertainty_note = models.TextField(blank=True)
    is_confirmed = models.BooleanField(null=True, blank=True)  # human review
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class SeverityAssessment(models.Model):
    anomaly_event = models.OneToOneField(AnomalyEvent, on_delete=models.CASCADE, related_name="severity")
    severity_level = models.PositiveSmallIntegerField(default=0)
    severity_label = models.CharField(max_length=32)
    severity_score = models.FloatField(default=0.0)
    main_reason = models.TextField(blank=True)
    supporting_factors = models.JSONField(default=dict, blank=True)
    confidence = models.FloatField(default=0.0)
    uncertainty = models.TextField(blank=True)
    recommended_action = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-severity_score", "-created_at"]


class SecurityAlert(models.Model):
    STATUS_CHOICES = [
        ("new", "New"),
        ("acknowledged", "Acknowledged"),
        ("investigating", "Investigating"),
        ("resolved", "Resolved"),
        ("false_positive", "False Positive"),
    ]
    alert_id = models.CharField(max_length=32, unique=True, db_index=True)
    anomaly_event = models.OneToOneField(AnomalyEvent, on_delete=models.CASCADE, related_name="alert")
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="alerts")
    observation = models.ForeignKey(ADSBObservation, on_delete=models.CASCADE, related_name="alerts")
    title = models.CharField(max_length=200)
    summary = models.TextField(blank=True)
    threat_category = models.CharField(max_length=64)
    severity_level = models.PositiveSmallIntegerField(default=0)
    severity_label = models.CharField(max_length=32)
    severity_score = models.FloatField(default=0.0)
    model_name = models.CharField(max_length=100, blank=True)
    anomaly_score = models.FloatField(default=0.0)
    confidence = models.FloatField(default=0.0)
    evidence = models.JSONField(default=dict, blank=True)
    explanation = models.TextField(blank=True)
    recommended_action = models.TextField(blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="new")
    assigned_to = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="assigned_alerts")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]


class SecurityIncident(models.Model):
    STATUS_CHOICES = [
        ("open", "Open"),
        ("investigating", "Investigating"),
        ("contained", "Contained"),
        ("resolved", "Resolved"),
        ("closed", "Closed"),
        ("false_positive", "False Positive"),
    ]
    incident_id = models.CharField(max_length=32, unique=True, db_index=True)
    alert = models.ForeignKey(SecurityAlert, on_delete=models.SET_NULL, null=True, blank=True, related_name="incidents")
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="incidents")
    title = models.CharField(max_length=200)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="open")
    severity_level = models.PositiveSmallIntegerField(default=0)
    severity_label = models.CharField(max_length=32, blank=True)
    summary = models.TextField(blank=True)
    findings = models.TextField(blank=True)
    preventive_recommendations = models.TextField(blank=True)
    opened_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="opened_incidents")
    assigned_to = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="assigned_incidents")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]


class InvestigationNote(models.Model):
    incident = models.ForeignKey(SecurityIncident, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    note = models.TextField()
    is_internal = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]


class RecoveryRecord(models.Model):
    aircraft = models.ForeignKey(Aircraft, on_delete=models.CASCADE, related_name="recoveries")
    observation = models.ForeignKey(ADSBObservation, on_delete=models.SET_NULL, null=True, blank=True, related_name="recoveries")
    method = models.CharField(max_length=100, default="NARX-inspired MLPRegressor (simplified prototype)")
    original_values = models.JSONField(default=dict)
    reconstructed_values = models.JSONField(default=dict)
    confidence = models.FloatField(default=0.0)
    notes = models.TextField(blank=True)
    is_applied = models.BooleanField(default=False)  # always false - never overwrite original
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class AuditLog(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    action = models.CharField(max_length=100)
    target_type = models.CharField(max_length=100, blank=True)
    target_id = models.CharField(max_length=100, blank=True)
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.action}"
