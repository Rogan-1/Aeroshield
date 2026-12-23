from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model
from core.services.demo_data import generate_demo_dataset


class Command(BaseCommand):
    help = "Create demo user, generate synthetic ADS-B dataset, train model, and run detection."

    def handle(self, *args, **options):
        User = get_user_model()
        if not User.objects.filter(username="admin").exists():
            User.objects.create_superuser("admin", "admin@aeroshield.local", "AeroShield@123")
            self.stdout.write(self.style.SUCCESS("Created demo superuser: admin / AeroShield@123"))
        else:
            self.stdout.write("Demo admin user already exists.")

        ds = generate_demo_dataset(actor=None)
        self.stdout.write(self.style.SUCCESS(f"Generated dataset: {ds.name} ({ds.row_count} rows)"))
        from core.services.pipeline import run_feature_extraction, train_isolation_forest, run_detection

        feat = run_feature_extraction(dataset_id=ds.id)
        self.stdout.write(f"Features: {feat}")
        train = train_isolation_forest(dataset_id=ds.id)
        self.stdout.write(f"Model: {train}")
        det = run_detection(dataset_id=ds.id)
        self.stdout.write(self.style.SUCCESS(f"Detection: {det}"))
        self.stdout.write(self.style.SUCCESS("Demo ready. Run: python manage.py runserver"))
