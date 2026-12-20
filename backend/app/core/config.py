from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT / ".env", env_file_encoding="utf-8", extra="ignore", hide_input_in_errors=True
    )

    db_host: str = "localhost"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = "secureflow"
    db_user: str = "secureflow"
    db_password: SecretStr = Field(min_length=1)
    app_version: str = "0.6.0"
    app_origin: str = "http://localhost:5173"
    session_hours: int = Field(default=8, ge=1, le=24)
    login_window_seconds: int = Field(default=900, ge=60, le=3600)
    login_account_limit: int = Field(default=5, ge=1, le=20)
    login_address_limit: int = Field(default=50, ge=5, le=500)

    @model_validator(mode="after")
    def validate_origin(self) -> "Settings":
        parsed = urlsplit(self.app_origin)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
            or (
                parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            )
        ):
            raise ValueError(
                "APP_ORIGIN must be an exact HTTPS origin or local loopback HTTP origin"
            )
        return self

    @property
    def secure_cookies(self) -> bool:
        return self.app_origin.startswith("https://")

    def database_url(self) -> URL:
        # Construct the URL rather than interpolating potentially reserved characters.
        return URL.create(
            "postgresql+psycopg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )
