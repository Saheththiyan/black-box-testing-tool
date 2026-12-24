"""Settings of KTScan Hub, the internal web app that stores reports. Set these in the environment:

KTSCAN_HUB_DATA   folder for the database and the secret key (default ~/.local/share/ktscan-hub)
KTSCAN_HUB_HOSTS  host names the server answers to, separated by commas (default localhost,127.0.0.1)
KTSCAN_HUB_DEV    1 to try it on your own computer without HTTPS. Never set it on a real server.
"""
import os
import secrets
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))  # reports use the same code as the desktop app

TRIAL = os.environ.get("KTSCAN_HUB_DEV") == "1"
DEBUG = False  # never: its error pages show settings, code and addresses
ALLOWED_HOSTS = os.environ.get("KTSCAN_HUB_HOSTS", "localhost,127.0.0.1").split(",")

# Outside the repo, so reports are never committed.
DATA = Path(os.environ.get("KTSCAN_HUB_DATA") or Path.home() / ".local/share/ktscan-hub")
DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
_key = DATA / "secret_key"
if not _key.exists():
    with open(os.open(_key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
        file.write(secrets.token_urlsafe(50))
SECRET_KEY = _key.read_text()

INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
                  "django.contrib.messages", "django.contrib.staticfiles", "hub"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "hub.middleware.private_pages",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",  # every page needs a login unless it says otherwise
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "hub.urls"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True,
    "OPTIONS": {"context_processors": ["django.template.context_processors.request",
                                       "django.contrib.auth.context_processors.auth",
                                       "django.contrib.messages.context_processors.messages"]}}]
DATABASES = {"default": {
    "ENGINE": "django.db.backends.sqlite3", "NAME": DATA / "hub.sqlite3",
    "OPTIONS": {"init_command": "PRAGMA secure_delete = ON"}}}  # a deleted report must not linger in the file
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": f"django.contrib.auth.password_validation.{name}"}
    for name in ("UserAttributeSimilarityValidator", "CommonPasswordValidator", "NumericPasswordValidator")
] + [{"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}}]
LOGIN_URL, LOGIN_REDIRECT_URL, LOGOUT_REDIRECT_URL = "login", "dashboard", "login"
SESSION_COOKIE_AGE = 12 * 60 * 60  # reports can hold live passwords, so nobody stays logged in for weeks
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = not TRIAL
CSRF_COOKIE_HTTPONLY = True

STATIC_URL = "static/"
LOGGING = {"version": 1, "disable_existing_loggers": False,  # errors go to the console, as visitors see no details
           "handlers": {"console": {"class": "logging.StreamHandler"}},
           "root": {"handlers": ["console"], "level": "WARNING"}}
USE_TZ, TIME_ZONE = True, "UTC"
