from __future__ import annotations

import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db.models import Q

from core.models import DatasetSource


class Command(BaseCommand):
    help = "Evaluate the active AeroShield model against recorded labels in a dataset and print JSON metrics."

    def add_arguments(self, parser):
        parser.add_argument("--dataset-id", type=int, help="DatasetSource ID to evaluate.")
        parser.add_argument("--latest-labeled", action="store_true", help="Use the latest dataset marked as containing original/synthetic labels.")
        parser.add_argument("--model-name", default="aeroshield-iforest", help="Active model name (default: aeroshield-iforest).")
        parser.add_argument("--output", help="Optional path to write metrics JSON.")

    def handle(self, *args, **options):
        if options.get("dataset_id"):
            dataset_id = int(options["dataset_id"])
        elif options.get("latest_labeled"):
            dataset = (
                DatasetSource.objects.filter(
                    Q(attack_labels_synthetic=True) | Q(attack_labels_original=True)
                )
                .order_by("-created_at", "-id")
                .first()
            )
            if dataset is None:
                raise CommandError("No labelled dataset found. Use --dataset-id for a dataset with recorded labels.")
            dataset_id = int(dataset.id)
        else:
            raise CommandError("Specify --dataset-id or --latest-labeled.")

        from core.services.pipeline import evaluate_on_dataset

        result = evaluate_on_dataset(dataset_id, model_name=options.get("model_name") or "aeroshield-iforest")
        payload = json.dumps(result, indent=2, default=str)
        output = options.get("output")
        if output:
            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload, encoding="utf-8")
            self.stdout.write(self.style.SUCCESS(f"Wrote evaluation metrics to {out_path}"))
        if result.get("error"):
            raise CommandError(payload)
        self.stdout.write(payload)
