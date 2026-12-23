from django.conf import settings


def aeroshield_context(request):
    return {
        "app_name": "AEROSHIELD",
        "app_tagline": "AI-Powered Aviation Cybersecurity Monitoring",
    }
