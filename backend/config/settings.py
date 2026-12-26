"""
AI-NIDS Backend Configuration.

Reads settings from environment variables (via .env file).
The app refuses to start if SECRET_KEY is missing or set to the placeholder.
"""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import field_validator
from typing import List


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
    )
    # ---- Security ----
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # ---- Database ----
    DATABASE_URL: str = "sqlite:///./ainids.db"

    # ---- CORS ----
    ALLOWED_ORIGINS: str = "http://localhost:5173"

    # ---- Upload ----
    MAX_UPLOAD_MB: int = 200

    # ---- Detection ----
    ALERT_THRESHOLD: int = 25  # risk score 0-100 (matches MEDIUM band 25-49)

    # ---- Response ----
    RESPONSE_MODE: str = "dry-run"  # "dry-run" | "enabled"

    # ---- Threat Intelligence (All optional; missing keys never block startup) ----
    ABUSEIPDB_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    GREYNOISE_API_KEY: str = ""
    GREYNOISE_ENABLED: bool = True
    GREYNOISE_ALLOW_ANONYMOUS: bool = True
    GREYNOISE_DAILY_BUDGET: int = 25
    THREATFOX_API_KEY: str = ""
    URLHAUS_API_KEY: str = ""
    TI_ENABLED: bool = True
    TI_LOCAL_ONLY: bool = False
    TI_CACHE_TTL_SECONDS: int = 86400
    TI_NEGATIVE_CACHE_TTL_SECONDS: int = 3600
    TI_REQUEST_TIMEOUT_S: float = 8.0
    TI_MAX_QUEUE_SIZE: int = 1024
    TI_MAX_CONCURRENCY: int = 4

    # ---- Optional Passive Sensors ----
    SURICATA_EVE_PATH: str = ""
    ZEEK_LOG_DIR: str = ""
    ZEEK_WSL_DISTRO: str = ""
    ZEEK_BIN_PATH: str = "/opt/zeek/bin/zeek"
    ZEEK_MODE: str = "auto"  # auto | offline_pcap | log_tailing | live_wsl
    ZEEK_INTERFACE: str = "eth0"

    @field_validator(
        "ZEEK_LOG_DIR",
        "ZEEK_WSL_DISTRO",
        "ZEEK_BIN_PATH",
        "ZEEK_MODE",
        "ZEEK_INTERFACE",
        "SURICATA_EVE_PATH",
        mode="before",
    )
    @classmethod
    def strip_sensor_whitespace(cls, v):
        if v is None:
            return ""
        return str(v).strip()

    @field_validator(
        "ABUSEIPDB_API_KEY",
        "VIRUSTOTAL_API_KEY",
        "GREYNOISE_API_KEY",
        "THREATFOX_API_KEY",
        "URLHAUS_API_KEY",
        mode="before",
    )
    @classmethod
    def strip_api_key_whitespace(cls, v):
        if v is None:
            return ""
        return str(v).strip()

    @field_validator("SECRET_KEY")
    @classmethod
    def secret_key_must_be_set(cls, v: str) -> str:
        if not v or v == "CHANGE_ME_TO_A_STRONG_RANDOM_STRING":
            raise ValueError(
                "SECRET_KEY is not set or still uses the placeholder value. "
                "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
            )
        if len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long.")
        return v

    @property
    def allowed_origins_list(self) -> List[str]:
        """Parse comma-separated ALLOWED_ORIGINS into a list."""
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",")]


@lru_cache()
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
