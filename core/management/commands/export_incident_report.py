from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.template.loader import render_to_string

from core.models import SecurityIncident
from core.views import _incident_report_rows


class Command(BaseCommand):
    help = "Export one AeroShield incident report as CSV, JSON, HTML, or PDF (PDF requires reportlab)."

    def add_arguments(self, parser):
        parser.add_argument("--incident-id", required=True, help="Incident ID, e.g. INC-000001.")
        parser.add_argument("--format", dest="export_format", choices=["csv", "json", "html", "pdf"], default="csv", help="Output format (default: csv).")
        parser.add_argument("--output", help="Output path. Defaults to reports/<INCIDENT_ID>_report.<ext>.")

    def handle(self, *args, **options):
        incident_id = options["incident_id"]
        try:
            incident = SecurityIncident.objects.select_related("aircraft", "alert").get(incident_id=incident_id)
        except SecurityIncident.DoesNotExist as exc:
            raise CommandError(f"Incident not found: {incident_id}") from exc

        row = _incident_report_rows(incident)
        fmt = options.get("export_format") or "csv"
        reports_dir = Path(settings.BASE_DIR) / "reports"
        ext = {"csv": "csv", "json": "json", "html": "html", "pdf": "pdf"}[fmt]
        out_path = Path(options["output"]) if options.get("output") else reports_dir / f"{incident.incident_id}_report.{ext}"
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=list(row.keys()))
            writer.writeheader()
            writer.writerow(row)
            out_path.write_text(buf.getvalue(), encoding="utf-8")
        elif fmt == "json":
            out_path.write_text(json.dumps(row, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        elif fmt == "html":
            html = render_to_string("core/report_print.html", {"incident": incident, "row": row})
            out_path.write_text(html, encoding="utf-8")
        elif fmt == "pdf":
            try:
                from reportlab.lib.pagesizes import A4
                from reportlab.lib.styles import getSampleStyleSheet
                from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
                from reportlab.lib import colors
            except Exception as exc:
                raise CommandError("PDF export requires reportlab. Install it or use --format csv/json/html.") from exc

            def esc(value):
                return str(value or "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

            buf = io.BytesIO()
            doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
            styles = getSampleStyleSheet()
            story = [
                Paragraph("AEROSHIELD Security Incident Report", styles["Title"]),
                Paragraph(f"Incident: {esc(row['incident_id'])} | Status: {esc(row['final_status'])}", styles["Heading2"]),
                Spacer(1, 8),
            ]
            data = [
                ["Aircraft", f"{row['aircraft_icao24']} ({row['aircraft_callsign']})"],
                ["Detection Timestamp", row["detection_timestamp"]],
                ["Threat Category", row["threat_category"]],
                ["Severity", f"{row['severity_level']} (score: {row['severity_score']})"],
                ["Anomaly Score", str(row["anomaly_score"])],
                ["Final Status", row["final_status"]],
            ]
            table = Table(data, colWidths=[160, 340])
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef3f8")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]))
            story.extend([
                table,
                Spacer(1, 10),
                Paragraph("Explanation", styles["Heading3"]),
                Paragraph(esc(row["explanation"]), styles["BodyText"]),
                Spacer(1, 8),
                Paragraph("Recommended Preventive Measures", styles["Heading3"]),
                Paragraph(esc(row["recommended_preventive_measures"]).replace("\n", "<br/>"), styles["BodyText"]),
                Spacer(1, 8),
                Paragraph("Investigation Notes", styles["Heading3"]),
                Paragraph(esc(row["investigation_notes"]), styles["BodyText"]),
                Spacer(1, 8),
                Paragraph("<i>Decision-support prototype output. Human review required. No automatic operational actions are taken.</i>", styles["Italic"]),
            ])
            doc.build(story)
            out_path.write_bytes(buf.getvalue())

        self.stdout.write(self.style.SUCCESS(f"Wrote {fmt.upper()} incident report to {out_path}"))
