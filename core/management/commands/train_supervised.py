from __future__ import annotations

import json

from django.core.management.base import BaseCommand, CommandError
from django.db.models import Q

from core.models import DatasetSource


class Command(BaseCommand):
    help = "Train the optional supervised Random Forest detector from recorded dataset labels."

    def add_arguments(self, parser):
        parser.add_argument("--dataset-id", type=int, help="DatasetSource ID with recorded labels.")
        parser.add_argument("--latest-labeled", action="store_true", help="Use the latest dataset marked as containing original/synthetic labels.")
        parser.add_argument("--name", default="aeroshield-rf-supervised", help="Model name (default: aeroshield-rf-supervised).")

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

        from core.services.pipeline import train_supervised_random_forest

        result = train_supervised_random_forest(dataset_id=dataset_id, name=options.get("name") or "aeroshield-rf-supervised")
        payload = json.dumps(result, indent=2, default=str)
        if result.get("error"):
            raise CommandError(payload)
        self.stdout.write(payload)
