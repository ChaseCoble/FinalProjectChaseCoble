# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import os
from pathlib import Path


os.environ.setdefault("DJANGO_SECRET_KEY", "abcdefghij" * 6)
os.environ.setdefault("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")


from config.settings import *  # noqa: E402,F401,F403
TEST_DB_PATH = Path(__file__).resolve().parent / "test_db.sqlite3"
DATABASES["default"]["NAME"] = TEST_DB_PATH
DATABASES["default"]["TEST"] = {"NAME": TEST_DB_PATH}
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]  # speed only
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}
