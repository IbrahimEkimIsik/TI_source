import httpx

from config import settings
from models.schemas import ServiceResult

BASE_URL = "https://api.abuseipdb.com/api/v2"
TIMEOUT = 20.0


async def check_ip(ip: str) -> ServiceResult:
    if not settings.abuseipdb_enabled:
        return ServiceResult(source="abuseipdb", status="disabled", error_message="API key not configured")
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        try:
            resp = await client.get(
                f"{BASE_URL}/check",
                headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            )
            if resp.status_code == 429:
                return ServiceResult(source="abuseipdb", status="error", error_message="Rate limit reached")
            resp.raise_for_status()
            d = resp.json().get("data", {})
            data = {
                "abuse_confidence_score": d.get("abuseConfidenceScore", 0),
                "total_reports": d.get("totalReports", 0),
                "last_reported": d.get("lastReportedAt"),
                "country": d.get("countryCode"),
                "isp": d.get("isp"),
                "usage_type": d.get("usageType"),
                "domain": d.get("domain"),
                "is_tor": d.get("isTor", False),
                "is_public": d.get("isPublic", True),
                "report_url": f"https://www.abuseipdb.com/check/{ip}",
            }
            return ServiceResult(source="abuseipdb", status="ok", data=data)
        except httpx.HTTPStatusError as e:
            return ServiceResult(source="abuseipdb", status="error", error_message=str(e))
        except Exception as e:
            return ServiceResult(source="abuseipdb", status="error", error_message=f"Request failed: {e}")
