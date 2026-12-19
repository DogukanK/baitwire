"""WSGI config for the Standup project: exposes the callable as ``application``."""
import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "standup.settings")

application = get_wsgi_application()
