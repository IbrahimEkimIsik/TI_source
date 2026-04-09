from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    urlscan_api_key: str = ""

    @property
    def virustotal_enabled(self) -> bool:
        return bool(self.virustotal_api_key)

    @property
    def abuseipdb_enabled(self) -> bool:
        return bool(self.abuseipdb_api_key)

    @property
    def urlscan_enabled(self) -> bool:
        return bool(self.urlscan_api_key)


settings = Settings()
