"""
config.py — Configuration for SecurePortal
"""
import os
from pathlib import Path
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.environ.get("SECRET_KEY", "secureportal-dev-secret-key-9f8a3c2e1b4d")
PERMANENT_SESSION_LIFETIME = timedelta(minutes=int(os.environ.get("SESSION_TIMEOUT_MINUTES", "30")))
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = False

DATABASE_PATH = BASE_DIR / "secureportal.db"

SOC_API_URL = os.environ.get("SOC_API_URL", "http://127.0.0.1:5001/api/events")
SOC_API_KEY = os.environ.get("SOC_API_KEY", "soc-secret-key-2026")
SOC_TIMEOUT_SECONDS = float(os.environ.get("SOC_TIMEOUT_SECONDS", "3.0"))
SOC_MAX_RETRIES = int(os.environ.get("SOC_MAX_RETRIES", "2"))

RATE_LIMIT_LOGIN_MAX = int(os.environ.get("RATE_LIMIT_LOGIN_MAX", "15"))
RATE_LIMIT_LOGIN_WINDOW_SECONDS = int(os.environ.get("RATE_LIMIT_LOGIN_WINDOW_SECONDS", "60"))

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "5000"))
DEBUG = os.environ.get("DEBUG", "True").lower() in ("true", "1", "yes")
