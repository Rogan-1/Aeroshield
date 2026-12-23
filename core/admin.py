from django.contrib import admin

from .models import (
    ADSBObservation,
    Aircraft,
    AnomalyEvent,
    AuditLog,
    DatasetSource,
    ExtractedFeature,
    FlightContext,
    FlightSession,
    InvestigationNote,
    ModelPrediction,
    ModelVersion,
    RecoveryRecord,
    SecurityAlert,
    SecurityIncident,
    SeverityAssessment,
)


@admin.register(DatasetSource)
class DatasetSourceAdmin(admin.ModelAdmin):
    list_display = ("name", "kind", "row_count", "attack_labels_synthetic", "attack_labels_original", "created_at")
    list_filter = ("kind", "attack_labels_synthetic", "attack_labels_original", "created_at")
    search_fields = ("name", "original_source", "file_name", "source_url")
    readonly_fields = ("created_at",)


@admin.register(Aircraft)
class AircraftAdmin(admin.ModelAdmin):
    list_display = ("icao24", "callsign", "observation_count", "last_seen", "last_latitude", "last_longitude")
    search_fields = ("icao24", "callsign")
    list_filter = ("last_seen",)


@admin.register(FlightSession)
class FlightSessionAdmin(admin.ModelAdmin):
    list_display = ("session_key", "aircraft", "dataset", "start_time", "end_time", "point_count", "is_simulated")
    list_filter = ("is_simulated", "start_time")
    search_fields = ("session_key", "aircraft__icao24", "aircraft__callsign")


@admin.register(ADSBObservation)
class ADSBObservationAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "aircraft", "callsign", "latitude", "longitude", "data_quality_flag", "is_simulated_attack")
    list_filter = ("data_quality_flag", "is_simulated_attack", "simulated_attack_type", "timestamp")
    search_fields = ("aircraft__icao24", "callsign", "squawk")
    date_hierarchy = "timestamp"


@admin.register(FlightContext)
class FlightContextAdmin(admin.ModelAdmin):
    list_display = ("aircraft", "context_type", "name", "is_reliable", "created_at")
    list_filter = ("context_type", "is_reliable")
    search_fields = ("aircraft__icao24", "name")


@admin.register(ExtractedFeature)
class ExtractedFeatureAdmin(admin.ModelAdmin):
    list_display = ("observation", "aircraft", "delta_t_seconds", "implied_speed_mps", "position_jump_m", "created_at")
    list_filter = ("created_at",)
    search_fields = ("aircraft__icao24",)


@admin.register(ModelVersion)
class ModelVersionAdmin(admin.ModelAdmin):
    list_display = ("name", "version", "algorithm", "is_active", "training_dataset", "created_at")
    list_filter = ("algorithm", "is_active", "created_at")
    search_fields = ("name", "version", "algorithm", "artifact_path")
    readonly_fields = ("created_at",)


@admin.register(ModelPrediction)
class ModelPredictionAdmin(admin.ModelAdmin):
    list_display = ("created_at", "aircraft", "model_name", "anomaly_score", "is_anomaly", "predicted_class", "confidence")
    list_filter = ("is_anomaly", "predicted_class", "model_name", "created_at")
    search_fields = ("aircraft__icao24", "model_name", "predicted_class")
    date_hierarchy = "created_at"


@admin.register(AnomalyEvent)
class AnomalyEventAdmin(admin.ModelAdmin):
    list_display = ("created_at", "aircraft", "classification", "title", "confidence", "is_confirmed")
    list_filter = ("classification", "is_confirmed", "created_at")
    search_fields = ("aircraft__icao24", "title")


@admin.register(SeverityAssessment)
class SeverityAssessmentAdmin(admin.ModelAdmin):
    list_display = ("anomaly_event", "severity_level", "severity_label", "severity_score", "confidence", "created_at")
    list_filter = ("severity_level", "severity_label")
    search_fields = ("anomaly_event__aircraft__icao24", "anomaly_event__title")
    ordering = ("-severity_score",)


@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ("alert_id", "created_at", "aircraft", "threat_category", "severity_label", "severity_score", "status", "assigned_to")
    list_filter = ("status", "severity_level", "severity_label", "threat_category", "created_at")
    search_fields = ("alert_id", "aircraft__icao24", "aircraft__callsign", "title", "threat_category")
    date_hierarchy = "created_at"


@admin.register(SecurityIncident)
class SecurityIncidentAdmin(admin.ModelAdmin):
    list_display = ("incident_id", "created_at", "aircraft", "severity_label", "status", "assigned_to", "alert")
    list_filter = ("status", "severity_level", "severity_label", "created_at")
    search_fields = ("incident_id", "aircraft__icao24", "aircraft__callsign", "title")
    date_hierarchy = "created_at"


@admin.register(InvestigationNote)
class InvestigationNoteAdmin(admin.ModelAdmin):
    list_display = ("created_at", "incident", "author", "is_internal")
    list_filter = ("is_internal", "created_at")
    search_fields = ("incident__incident_id", "note")


@admin.register(RecoveryRecord)
class RecoveryRecordAdmin(admin.ModelAdmin):
    list_display = ("created_at", "aircraft", "observation", "method", "confidence", "is_applied")
    list_filter = ("is_applied", "method", "created_at")
    search_fields = ("aircraft__icao24", "method")
    readonly_fields = ("created_at",)


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("created_at", "actor", "action", "target_type", "target_id")
    list_filter = ("action", "target_type", "created_at")
    search_fields = ("action", "target_type", "target_id", "actor__username")
    date_hierarchy = "created_at"
