"""
Django settings for AeroShield.
Uses SQLite by default for offline/lightweight operation.
Set AEROSHIELD_DB_ENGINE=mysql and related env vars for MySQL deployment.
"""
from pathlib import Path
import sys
import os

BASE_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = BASE_DIR / 'src'
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

SECRET_KEY = os.environ.get(
    "AEROSHIELD_SECRET_KEY",
    "django-insecure-aeroshield-dev-only-change-for-production-9f3a2c",
)
DEBUG = os.environ.get("AEROSHIELD_DEBUG", "1") == "1"
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("AEROSHIELD_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver").split(",") if h.strip()]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "core",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "aeroshield_config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "core.context_processors.aeroshield_context",
            ],
        },
    },
]

WSGI_APPLICATION = "aeroshield_config.wsgi.application"

DB_ENGINE = os.environ.get("AEROSHIELD_DB_ENGINE", "sqlite").lower()
if DB_ENGINE == "mysql":
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.mysql",
            "NAME": os.environ.get("AEROSHIELD_DB_NAME", "aeroshield"),
            "USER": os.environ.get("AEROSHIELD_DB_USER", "aeroshield"),
            "PASSWORD": os.environ.get("AEROSHIELD_DB_PASSWORD", ""),
            "HOST": os.environ.get("AEROSHIELD_DB_HOST", "127.0.0.1"),
            "PORT": os.environ.get("AEROSHIELD_DB_PORT", "3306"),
            "OPTIONS": {"charset": "utf8mb4", "init_command": "SET sql_mode='STRICT_TRANS_TABLES'"},
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 10}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"

SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = False
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"

# AeroShield application settings
AEROSHIELD_UPLOAD_MAX_BYTES = 25 * 1024 * 1024  # 25 MB
AEROSHIELD_ALLOWED_UPLOAD_EXTENSIONS = {".csv", ".json"}
AEROSHIELD_MODEL_DIR = BASE_DIR / "models"
AEROSHIELD_ARTIFACT_DIR = BASE_DIR / "artifacts"
AEROSHIELD_DATA_DIR = BASE_DIR / "data"
