from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = "django-insecure-9x2m4k7q1w8e5r3t6y0u"
DEBUG = True
ALLOWED_HOSTS = ["blog.exemplo.com.br"]

INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions", "corsheaders", "blog"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "blog",
        "USER": "blog",
        "PASSWORD": "Blog@Producao1",
        "HOST": "db.interno",
    }
}

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
]

SESSION_COOKIE_SECURE = False
CORS_ALLOW_ALL_ORIGINS = True
