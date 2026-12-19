import secrets

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    API_V1_STR: str = "/api/v1"
    PROJECT_NAME: str = "Inventory"
    secret_key: str = secrets.token_urlsafe(32)
    database_url: str = "postgresql://app:changethis@localhost:5432/app"
    access_token_expire_minutes: int = 60 * 24 * 8

    def cors_origins(self) -> list[str]:
        return []


settings = Settings()
