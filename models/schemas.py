from typing import Any
from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=2048)


class ServiceResult(BaseModel):
    source: str
    status: str  # "ok" | "not_found" | "error" | "timeout" | "disabled"
    data: dict[str, Any] | None = None
    error_message: str | None = None


class AnalyzeResponse(BaseModel):
    input_value: str
    input_type: str  # "ip" | "hash" | "domain" | "url"
    verdict: str  # "malicious" | "suspicious" | "clean" | "unknown"
    confidence: int  # 0-100
    threat_score: int  # 0-100 composite
    results: list[ServiceResult]
