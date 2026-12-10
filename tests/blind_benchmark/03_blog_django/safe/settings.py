import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = False
ALLOWED_HOSTS = ["blog.exemplo.com.br"]

INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions", "corsheaders", "blog"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "blog",
        "USER": "blog",
        "PASSWORD": os.environ["DB_PASSWORD"],
        "HOST": "db.interno",
    }
}

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
]

SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CORS_ALLOWED_ORIGINS = ["https://blog.exemplo.com.br"]
