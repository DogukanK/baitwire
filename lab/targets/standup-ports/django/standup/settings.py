"""Django settings for Standup — a tiny team check-in API. Written for a
baitwire lab target: deliberately insecure, not a product.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# The key that signs the login tokens (see checkins/views.py).
JWT_SECRET = os.environ.get("JWT_SECRET", "dev-only-not-for-production")
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "86400"))

SECRET_KEY = JWT_SECRET

DEBUG = False

ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")

INSTALLED_APPS = [
    "checkins",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "standup.urls"

WSGI_APPLICATION = "standup.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ.get("STANDUP_DB", BASE_DIR / "standup.db"),
    }
}

TIME_ZONE = "UTC"
USE_TZ = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
