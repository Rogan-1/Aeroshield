from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.core.management import call_command
from pathlib import Path
from unittest.mock import patch
import io
import json
import tempfile
import pandas as pd
import numpy as np

from aeroshield.severity import assess_severity
from aeroshield.ingest import validate_and_normalize
from aeroshield.features import extract_features
from aeroshield.detection import IsolationForestDetector, classify_threat

from core.services.demo_data import generate_demo_dataset
from core.services.pipeline import (
    evaluate_on_dataset,
    run_detection,
    run_feature_extraction,
    run_full_pipeline,
    train_isolation_forest,
    train_supervised_random_forest,
)
from core.models import (
    ADSBObservation,
    AnomalyEvent,
    DatasetSource,
    ModelPrediction,
    ModelVersion,
    SecurityAlert,
    SecurityIncident,
)


class SeverityEngineTests(TestCase):
    def test_critical_requires_corroboration_and_confidence(self):
        # High score but only single observation, low corroboration/confidence should NOT be critical.
        res = assess_severity(
            deviation_magnitude=1.0,
            anomaly_score=1.0,
            persistence_observations=1,
            trajectory_inconsistency=1.0,
            corroborating_evidence_count=1,
            expected_evidence_count=4,
            operational_context_impact=1.0,
            data_quality_reliability=0.5,
            prediction_confidence=0.4,
            has_correlated_context=False,
        )
        self.assertLess(res.severity_level, 5)
        self.assertLessEqual(res.severity_score, 100)

    def test_missing_data_does_not_inflate_severity(self):
        good = assess_severity(
            deviation_magnitude=0.6, anomaly_score=0.6, persistence_observations=3,
            trajectory_inconsistency=0.6, corroborating_evidence_count=2, expected_evidence_count=4,
            operational_context_impact=0.3, data_quality_reliability=1.0, prediction_confidence=0.8,
        )
        poor = assess_severity(
            deviation_magnitude=0.6, anomaly_score=0.6, persistence_observations=3,
            trajectory_inconsistency=0.6, corroborating_evidence_count=2, expected_evidence_count=4,
            operational_context_impact=0.3, data_quality_reliability=0.2, prediction_confidence=0.3,
        )
        self.assertLessEqual(poor.severity_score, good.severity_score)
        self.assertLess(poor.confidence, good.confidence)

    def test_normal_low_score(self):
        res = assess_severity(
            deviation_magnitude=0.0, anomaly_score=0.05, persistence_observations=1,
            trajectory_inconsistency=0.0, corroborating_evidence_count=0, expected_evidence_count=4,
            operational_context_impact=0.0, data_quality_reliability=1.0, prediction_confidence=0.8,
        )
        self.assertEqual(res.severity_level, 0)


class IngestValidationTests(TestCase):
    def test_missing_required_columns_blocked(self):
        df = pd.DataFrame({"foo": [1,2], "bar": [3,4]})
        _, report = validate_and_normalize(df)
        self.assertTrue(report.has_blocking_errors)
        self.assertIn("icao24", report.columns_missing_required)

    def test_invalid_rows_flagged_not_dropped(self):
        df = pd.DataFrame({
            "timestamp": ["2026-01-01T00:00:00Z", "not-a-time"],
            "icao24": ["abc123", "ABC123"],
            "latitude": [10.0, 999],
            "longitude": [20.0, 20.0],
            "velocity": [200, 200],
            "heading": [90, 90],
            "baro_altitude": [1000, 1000],
        })
        out, report = validate_and_normalize(df)
        self.assertEqual(report.total_rows, 2)
        self.assertEqual(report.invalid_rows, 1)
        self.assertEqual(report.valid_rows, 1)
        self.assertIn("data_quality_flag", out.columns)
        self.assertTrue((out["data_quality_flag"] == "invalid").any())


class FeatureExtractionTests(TestCase):
    def test_extracts_features(self):
        df = pd.DataFrame({
            "observation_id": [1,2,3],
            "aircraft_id": [1,1,1],
            "icao24": ["abc123","abc123","abc123"],
            "timestamp": pd.to_datetime(["2026-01-01T00:00:00Z","2026-01-01T00:00:30Z","2026-01-01T00:01:00Z"], utc=True),
            "latitude": [10.0, 10.01, 10.02],
            "longitude": [20.0, 20.01, 20.02],
            "baro_altitude": [1000, 1010, 1020],
            "velocity": [200, 200, 200],
            "heading": [90, 90, 90],
            "vertical_rate": [0,0,0],
        })
        out = extract_features(df)
        self.assertIn("implied_speed_mps", out.columns)
        self.assertIn("jump_anomaly", out.columns)
        self.assertIn("heading_bearing_diff_deg", out.columns)
        self.assertEqual(len(out), 3)
        # second row should have delta_t
        self.assertAlmostEqual(float(out.iloc[1]["delta_t_seconds"]), 30.0, places=1)


class DetectionTests(TestCase):
    def test_isolation_forest_trains_and_predicts(self):
        # normal-ish baseline with natural variation
        rng = np.random.default_rng(42)
        rows = []
        for i in range(120):
            rows.append({
                "delta_t_seconds": 30 + float(rng.normal(0, 2)),
                "implied_speed_mps": 210 + float(rng.normal(0, 10)),
                "reported_speed_mps": 210 + float(rng.normal(0, 8)),
                "speed_delta_mps": abs(float(rng.normal(0, 5))),
                "acceleration_mps2": abs(float(rng.normal(0, 0.5))),
                "heading_change_deg": abs(float(rng.normal(0, 3))),
                "altitude_change_m": abs(float(rng.normal(0, 20))),
                "vertical_rate_mps": float(rng.normal(0, 1)),
                "time_gap_anomaly": 0.01, "speed_anomaly": float(rng.uniform(0, 0.1)),
                "altitude_anomaly": float(rng.uniform(0, 0.1)),
                "heading_anomaly": float(rng.uniform(0, 0.1)),
                "jump_anomaly": float(rng.uniform(0, 0.05)), "missing_fields_ratio": 0.0,
            })
        # clearly anomalous observation
        rows.append({
            "delta_t_seconds": 300, "implied_speed_mps": 900, "reported_speed_mps": 100,
            "speed_delta_mps": 800, "acceleration_mps2": 50, "heading_change_deg": 170,
            "altitude_change_m": 5000, "vertical_rate_mps": 100,
            "time_gap_anomaly": 1.0, "speed_anomaly": 1.0, "altitude_anomaly": 1.0,
            "heading_anomaly": 1.0, "jump_anomaly": 1.0, "missing_fields_ratio": 0.0,
        })
        df = pd.DataFrame(rows)
        det = IsolationForestDetector(random_state=42)
        det.fit(df.iloc[:-1], contamination=0.05)
        preds = det.predict(df)
        self.assertEqual(len(preds), len(df))
        # anomalous row should score higher than median normal row
        normal_scores = [p["anomaly_score"] for p in preds[:-1]]
        self.assertGreater(preds[-1]["anomaly_score"], float(np.median(normal_scores)))

    def test_rule_classification_data_interruption(self):
        row = pd.Series({"delta_t_seconds": 300, "implied_speed_mps": 0, "reported_speed_mps": 0,
                         "heading_change_deg": 0, "altitude_change_m": 0, "position_jump_m": 0,
                         "time_gap_anomaly": 1.0, "speed_anomaly": 0, "altitude_anomaly": 0,
                         "heading_anomaly": 0, "jump_anomaly": 0, "missing_fields_ratio": 0})
        label, evidence, uncertainty = classify_threat(row)
        self.assertEqual(label, "Possible Data Interruption")
        self.assertIn("not by itself proof", uncertainty.lower())

    def test_rule_classification_replay_like_stale_position(self):
        row = pd.Series({
            "delta_t_seconds": 1.0, "implied_speed_mps": 1.0, "reported_speed_mps": 220.0,
            "heading_change_deg": 0.0, "altitude_change_m": 0.0, "position_jump_m": 1.0,
            "time_gap_anomaly": 0.0, "speed_anomaly": 0.8, "altitude_anomaly": 0.0,
            "heading_anomaly": 0.0, "jump_anomaly": 0.0, "missing_fields_ratio": 0.0,
            "heading_bearing_diff_deg": 0.0,
        })
        label, evidence, uncertainty = classify_threat(row)
        self.assertEqual(label, "Possible Replay")
        self.assertEqual(evidence.get("indicator"), "stale_repeated_observation")
        self.assertIn("only a replay-like indicator", uncertainty.lower())

    def test_rule_classification_spoofing_heading_bearing_mismatch(self):
        row = pd.Series({
            "delta_t_seconds": 30.0, "implied_speed_mps": 520.0, "reported_speed_mps": 230.0,
            "heading_change_deg": 5.0, "altitude_change_m": 100.0, "position_jump_m": 15600.0,
            "time_gap_anomaly": 0.0, "speed_anomaly": 0.8, "altitude_anomaly": 0.1,
            "heading_anomaly": 0.1, "jump_anomaly": 0.7, "missing_fields_ratio": 0.0,
            "heading_bearing_diff_deg": 140.0,
        })
        label, evidence, uncertainty = classify_threat(row)
        self.assertEqual(label, "Possible Spoofing")
        self.assertEqual(evidence.get("indicator"), "identity_position_inconsistency")
        self.assertIn("corroborate", uncertainty.lower())


class PipelineIntegrationTests(TestCase):
    def test_demo_pipeline_creates_alerts(self):
        User = get_user_model()
        user = User.objects.create_user(username="tester", password="StrongPass123!")
        ds = generate_demo_dataset(actor=user)
        self.assertIsInstance(ds, DatasetSource)
        self.assertGreater(ds.row_count, 100)
        feat = run_feature_extraction(dataset_id=ds.id, actor=user)
        self.assertFalse(feat.get("error"))
        train = train_isolation_forest(dataset_id=ds.id, actor=user)
        self.assertFalse(train.get("error"))
        det = run_detection(dataset_id=ds.id, actor=user)
        self.assertFalse(det.get("error"))
        self.assertGreater(ADSBObservation.objects.count(), 0)
        self.assertGreater(AnomalyEvent.objects.count(), 0)
        self.assertGreater(SecurityAlert.objects.count(), 0)
        # alerts have explanations and severity
        alert = SecurityAlert.objects.first()
        self.assertTrue(alert.explanation)
        self.assertIsNotNone(alert.severity_score)
        self.assertTrue(alert.recommended_action)


class DashboardSmokeTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username="tester2", password="StrongPass123!")
        self.client = Client()
        self.client.login(username="tester2", password="StrongPass123!")

    def test_pages_render(self):
        # seed minimal data
        ds = generate_demo_dataset(actor=self.user)
        run_feature_extraction(dataset_id=ds.id)
        train_isolation_forest(dataset_id=ds.id)
        run_detection(dataset_id=ds.id)
        urls = [
            '/', '/aircraft/', '/data/', '/anomalies/', '/threats/', '/severity/',
            '/alerts/', '/incidents/', '/recovery/', '/analytics/', '/reports/', '/settings/',
        ]
        for url in urls:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"{url} returned {resp.status_code}")


class SampleDatasetTests(TestCase):
    def test_sample_csv_exists_and_validates(self):
        sample = Path(__file__).resolve().parent.parent / "data" / "sample" / "aeroshield_sample_synthetic.csv"
        self.assertTrue(sample.is_file(), "Sample synthetic CSV must exist for manual/demo upload.")
        df = pd.read_csv(sample)
        self.assertTrue({"timestamp", "icao24", "latitude", "longitude"}.issubset(df.columns))
        _, report = validate_and_normalize(df)
        self.assertFalse(report.has_blocking_errors)
        self.assertGreater(report.valid_rows, 0)
        self.assertTrue(df["is_simulated_attack"].any(), "Sample should include labelled simulated anomalies.")


class EvaluationAndSupervisedTests(TestCase):
    def _prepare_dataset(self):
        ds = generate_demo_dataset(actor=None)
        features = run_feature_extraction(dataset_id=ds.id)
        self.assertFalse(features.get("error"))
        return ds

    def test_evaluate_on_dataset_returns_labelled_metrics(self):
        ds = self._prepare_dataset()
        trained = train_isolation_forest(dataset_id=ds.id)
        self.assertFalse(trained.get("error"))
        result = evaluate_on_dataset(ds.id)
        self.assertNotIn("error", result)
        self.assertEqual(result["rows"], ds.row_count)
        self.assertIn("accuracy", result)
        self.assertIn("false_positive_rate", result)
        self.assertIn("false_negative_rate", result)
        self.assertIn("matrix", result["confusion_matrix"])
        self.assertIn("Not comparable to OCREN", result["note"])

    def test_supervised_random_forest_trains_and_detects(self):
        ds = self._prepare_dataset()
        trained = train_supervised_random_forest(dataset_id=ds.id)
        self.assertFalse(trained.get("error"), trained)
        self.assertGreater(trained["train_rows"], 0)
        self.assertIn("holdout_metrics", trained)

        model = ModelVersion.objects.get(id=trained["model_version_id"])
        self.assertEqual(model.algorithm, "RandomForestClassifier")
        self.assertTrue(model.is_active)

        detection = run_detection(dataset_id=ds.id, model_name=model.name)
        self.assertFalse(detection.get("error"))
        self.assertGreater(detection["processed"], 0)

    def test_run_full_pipeline_uses_existing_or_new_model_once(self):
        ds = self._prepare_dataset()
        summary = run_full_pipeline(ds, evaluate=True)
        self.assertNotIn("error", summary)
        self.assertEqual(summary["features"]["rows"], ds.row_count)
        self.assertGreater(summary["detection"]["processed"], 0)
        self.assertIn("accuracy", summary["evaluation"])

    def test_rerun_detection_is_idempotent_for_same_model(self):
        ds = self._prepare_dataset()
        trained = train_isolation_forest(dataset_id=ds.id)
        self.assertFalse(trained.get("error"))
        first = run_detection(dataset_id=ds.id)
        self.assertFalse(first.get("error"))
        before_alerts = SecurityAlert.objects.count()
        before_events = AnomalyEvent.objects.count()
        before_preds = ModelPrediction.objects.filter(model_version_id=trained["model_version_id"]).count()

        second = run_detection(dataset_id=ds.id)
        self.assertFalse(second.get("error"))

        self.assertEqual(SecurityAlert.objects.count(), before_alerts)
        self.assertEqual(AnomalyEvent.objects.count(), before_events)
        self.assertEqual(ModelPrediction.objects.filter(model_version_id=trained["model_version_id"]).count(), before_preds)
        # No duplicate event/alert per observation.
        from django.db.models import Count
        self.assertEqual(list(AnomalyEvent.objects.values('observation_id').annotate(c=Count('id')).filter(c__gt=1)), [])
        self.assertEqual(list(SecurityAlert.objects.values('observation_id').annotate(c=Count('id')).filter(c__gt=1)), [])

    def test_rerun_reconciles_stale_alerts_when_model_marks_normal(self):
        ds = self._prepare_dataset()
        trained = train_isolation_forest(dataset_id=ds.id)
        self.assertFalse(trained.get("error"))
        first = run_detection(dataset_id=ds.id)
        self.assertFalse(first.get("error"))
        self.assertGreater(SecurityAlert.objects.count(), 0)
        alert = SecurityAlert.objects.order_by("-severity_score").first()
        # Create an incident to ensure history is preserved when alert is removed.
        incident = SecurityIncident.objects.create(
            incident_id="INC-STALE1",
            alert=alert,
            aircraft=alert.aircraft,
            title=alert.title,
            status="open",
            severity_level=alert.severity_level,
            severity_label=alert.severity_label,
            summary=alert.summary,
            preventive_recommendations=alert.recommended_action,
        )

        class AlwaysNormal:
            def predict(self, df):
                return [
                    {
                        "is_anomaly": False,
                        "anomaly_score": 0.05,
                        "predicted_class": "Normal",
                        "confidence": 0.95,
                        "evidence": {},
                        "explanation": "forced normal for test",
                    }
                    for _ in range(len(df))
                ]

        # Patch model loading so detection uses a deterministic "all normal" result.
        # This simulates a rerun where the active model no longer flags the observations.
        from core.services import pipeline as pipeline_mod
        original_loader = pipeline_mod.load_detector
        pipeline_mod.load_detector = lambda mv: AlwaysNormal()
        try:
            second = run_detection(dataset_id=ds.id)
        finally:
            pipeline_mod.load_detector = original_loader

        self.assertFalse(second.get("error"))
        self.assertEqual(second["events_created"], 0)
        self.assertEqual(second["alerts_created"], 0)
        self.assertGreater(second["stale_events_removed"], 0)
        self.assertEqual(SecurityAlert.objects.count(), 0)
        self.assertEqual(AnomalyEvent.objects.count(), 0)
        # Incident history remains; alert FK is nulled by SET_NULL.
        incident.refresh_from_db()
        self.assertIsNone(incident.alert_id)
        self.assertEqual(incident.incident_id, "INC-STALE1")


class ManagementCommandTests(TestCase):
    def test_evaluate_and_train_supervised_commands(self):
        ds = generate_demo_dataset(actor=None)
        run_feature_extraction(dataset_id=ds.id)
        train_isolation_forest(dataset_id=ds.id)

        out = io.StringIO()
        call_command("evaluate_dataset", dataset_id=ds.id, stdout=out)
        payload = json.loads(out.getvalue())
        self.assertIn("accuracy", payload)
        self.assertEqual(payload["dataset_id"], ds.id)

        out = io.StringIO()
        call_command("train_supervised", dataset_id=ds.id, stdout=out)
        trained = json.loads(out.getvalue())
        self.assertEqual(trained["name"], "aeroshield-rf-supervised")
        self.assertTrue(ModelVersion.objects.filter(name="aeroshield-rf-supervised", is_active=True).exists())

    def test_run_pipeline_and_export_incident_commands(self):
        ds = generate_demo_dataset(actor=None)
        out = io.StringIO()
        call_command("run_pipeline", dataset_id=ds.id, evaluate=True, stdout=out)
        summary = json.loads(out.getvalue())
        self.assertNotIn("error", summary)
        self.assertGreater(summary["detection"]["processed"], 0)

        alert = SecurityAlert.objects.order_by("-severity_score").first()
        self.assertIsNotNone(alert)
        incident = SecurityIncident.objects.create(
            incident_id="INC-TEST01",
            alert=alert,
            aircraft=alert.aircraft,
            title=alert.title,
            status="open",
            severity_level=alert.severity_level,
            severity_label=alert.severity_label,
            summary=alert.summary,
            preventive_recommendations=alert.recommended_action,
        )

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "incident.csv"
            json_path = Path(tmp) / "incident.json"
            out = io.StringIO()
            call_command("export_incident_report", incident_id=incident.incident_id, export_format="csv", output=str(csv_path), stdout=out)
            self.assertTrue(csv_path.is_file())
            self.assertIn("INC-TEST01", csv_path.read_text(encoding="utf-8"))

            out = io.StringIO()
            call_command("export_incident_report", incident_id=incident.incident_id, export_format="json", output=str(json_path), stdout=out)
            row = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(row["incident_id"], "INC-TEST01")
            self.assertEqual(row["aircraft_icao24"], alert.aircraft.icao24)
