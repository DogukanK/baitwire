import os

import dj_database_url
import dj_email_url

SECRET_KEY = os.environ.get("SECRET_KEY")
RSA_PRIVATE_KEY = os.environ.get("RSA_PRIVATE_KEY", None)
DEBUG = os.environ.get("DEBUG", "True").lower() in ("true", "1")
DATABASES = {
    "default": dj_database_url.config(
        default="postgres://shop:shop@localhost:5432/shop", conn_max_age=600
    )
}
EMAIL = dj_email_url.config()
RESET_PASSWORD_LOCK_TIME = os.environ.get("RESET_PASSWORD_LOCK_TIME", "15 minutes")
OAUTH_UPDATE_LAST_LOGIN_THRESHOLD = os.environ.get("OAUTH_UPDATE_LAST_LOGIN_THRESHOLD")
AWS_MEDIA_PRIVATE_BUCKET_NAME = os.environ.get("AWS_MEDIA_PRIVATE_BUCKET_NAME")
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID")
AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY")
AUTH_BACKEND_TOKEN = os.environ.get("AUTH_BACKEND_TOKEN", "false") == "true"
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "")
GOOGLE_APPLICATION_CREDENTIALS = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
