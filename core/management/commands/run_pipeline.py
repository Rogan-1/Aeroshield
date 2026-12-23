from __future__ import annotations

import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from core.models import DatasetSource


class Command(BaseCommand):
    help = (
        "Run the AeroShield pipeline (features -> optional model training -> detection) "
        "for an existing dataset, the latest dataset, or a newly imported CSV/JSON/Parquet file."
    )

    def add_arguments(self, parser):
        group = parser.add_mutually_exclusive_group(required=False)
        group.add_argument("--dataset-id", type=int, help="Existing DatasetSource ID.")
        group.add_argument("--latest", action="store_true", help="Use the most recently imported dataset.")
        group.add_argument("--file", dest="file_path", help="Import this CSV/JSON/Parquet file first, then run the pipeline.")
        parser.add_argument("--name", default="", help="Dataset name when using --file (defaults to file name).")
        parser.add_argument("--source", dest="original_source", default="", help="Dataset origin/provenance when using --file.")
        parser.add_argument("--kind", choices=["real", "simulated", "mixed"], default="simulated", help="Dataset kind when using --file.")
        parser.add_argument("--description", default="", help="Dataset description when using --file.")
        parser.add_argument("--synthetic-labels", action="store_true", help="Mark imported file as containing synthetic attack labels.")
        parser.add_argument("--original-labels", action="store_true", help="Mark imported file as containing original/source attack labels.")
        parser.add_argument("--model-name", default="aeroshield-iforest", help="Active/training model name (default: aeroshield-iforest).")
        parser.add_argument("--contamination", type=float, default=0.05, help="Isolation Forest contamination used only if training is needed.")
        parser.add_argument("--no-train", action="store_true", help="Do not train a new model if none is active.")
        parser.add_argument("--force-train", action="store_true", help="Train and activate a fresh model even if one is already active.")
        parser.add_argument("--evaluate", action="store_true", help="Also evaluate against recorded dataset labels after detection.")
        parser.add_argument("--output", help="Optional path to write the JSON summary.")

    def handle(self, *args, **options):
        dataset = None
        import_result = None

        if options.get("file_path"):
            file_path = Path(options["file_path"])
            if not file_path.is_file():
                raise CommandError(f"File not found: {file_path}")
            from core.services.pipeline import import_dataset

            dataset, import_result = import_dataset(
                file_path=str(file_path),
                name=options.get("name") or file_path.name,
                original_source=options.get("original_source") or "CLI import",
                kind=options.get("kind") or "simulated",
                description=options.get("description") or "",
                attack_labels_synthetic=bool(options.get("synthetic_labels")),
                attack_labels_original=bool(options.get("original_labels")),
            )
            if dataset is None:
                raise CommandError(json.dumps(import_result, indent=2, default=str))
        elif options.get("dataset_id"):
            try:
                dataset = DatasetSource.objects.get(id=options["dataset_id"])
            except DatasetSource.DoesNotExist as exc:
                raise CommandError(f"Dataset ID not found: {options['dataset_id']}") from exc
        elif options.get("latest"):
            dataset = DatasetSource.objects.order_by("-created_at", "-id").first()
            if dataset is None:
                raise CommandError("No datasets found. Import a dataset or run seed_demo first.")
        else:
            raise CommandError("Specify --dataset-id, --latest, or --file.")

        from core.services.pipeline import run_full_pipeline

        summary = run_full_pipeline(
            dataset,
            model_name=options.get("model_name") or "aeroshield-iforest",
            train_if_missing=not options.get("no_train"),
            force_train=bool(options.get("force_train")),
            contamination=float(options.get("contamination") or 0.05),
            evaluate=bool(options.get("evaluate")),
        )
        summary["dataset"] = {
            "id": dataset.id,
            "name": dataset.name,
            "kind": dataset.kind,
            "row_count": dataset.row_count,
        }
        if import_result is not None:
            summary["import"] = import_result

        payload = json.dumps(summary, indent=2, default=str)
        output = options.get("output")
        if output:
            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload, encoding="utf-8")
            self.stdout.write(self.style.SUCCESS(f"Wrote pipeline summary to {out_path}"))
        if summary.get("error"):
            raise CommandError(payload)
        self.stdout.write(payload)
