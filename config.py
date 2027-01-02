from datetime import timedelta
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """Base configuration for CertiTrust."""

    APP_NAME = "CertiTrust"
    APP_TAGLINE = "Your Achievement. Our Digital Trust."

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")

    # Database
    DATABASE_PATH = str(
        BASE_DIR / os.environ.get("DATABASE_PATH", "instance/certitrust.db")
    )

    # Cryptographic Keys (server-side only; never exposed to frontend)
    KEYS_DIR = str(BASE_DIR / "keys")
    PRIVATE_KEY_PATH = str(
        BASE_DIR / os.environ.get("PRIVATE_KEY_PATH", "keys/ed25519_private.pem")
    )
    PUBLIC_KEY_PATH = str(
        BASE_DIR / os.environ.get("PUBLIC_KEY_PATH", "keys/ed25519_public.pem")
    )

    # Generated Certificates Output
    CERTIFICATES_DIR = str(
        BASE_DIR / os.environ.get("CERTIFICATES_DIR", "generated_certificates")
    )

    # Base URL for QR verification links (prefers APP_BASE_URL, then Render's RENDER_EXTERNAL_URL)
    _raw_base_url = (
        os.environ.get("APP_BASE_URL")
        or os.environ.get("RENDER_EXTERNAL_URL")
        or ""
    ).strip().rstrip("/")
    APP_BASE_URL = _raw_base_url or (
        "" if os.environ.get("FLASK_ENV") == "production" else "http://127.0.0.1:5000"
    )

    # Hackathon certificate target
    HACKATHON_TARGET_CERTIFICATES = 400

    # Session & upload limits
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
    SEND_FILE_MAX_AGE_DEFAULT = 3600
