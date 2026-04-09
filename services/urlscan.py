import asyncio

import httpx

from config import settings
from models.schemas import ServiceResult

BASE_URL = "https://urlscan.io/api/v1"
POLL_INTERVAL = 3  # seconds between polls
MAX_POLLS = 12     # 36 seconds total
TIMEOUT = 20.0


async def scan_url(url: str) -> ServiceResult:
    if not settings.urlscan_enabled:
        return ServiceResult(source="urlscan", status="disabled", error_message="API key not configured")
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        try:
            # Submit scan
            resp = await client.post(
                f"{BASE_URL}/scan/",
                headers={
                    "API-Key": settings.urlscan_api_key,
                    "Content-Type": "application/json",
                },
                json={"url": url, "visibility": "public"},
            )
            if resp.status_code == 429:
                return ServiceResult(source="urlscan", status="error", error_message="Rate limit reached")
            if resp.status_code == 400:
                detail = resp.json().get("message", "Bad request")
                return ServiceResult(source="urlscan", status="error", error_message=detail)
            resp.raise_for_status()
            scan_data = resp.json()
            uuid = scan_data.get("uuid")
            result_url = scan_data.get("result")

            if not uuid:
                return ServiceResult(source="urlscan", status="error", error_message="No scan UUID returned")

            # Poll for result
            for attempt in range(MAX_POLLS):
                await asyncio.sleep(POLL_INTERVAL)
                result_resp = await client.get(f"{BASE_URL}/result/{uuid}/")
                if result_resp.status_code == 404:
                    continue  # Not ready yet
                if result_resp.status_code == 200:
                    return _parse_result(result_resp.json(), result_url or f"https://urlscan.io/result/{uuid}/")
                # Unexpected status
                break

            return ServiceResult(
                source="urlscan",
                status="timeout",
                data={"result_url": result_url or f"https://urlscan.io/result/{uuid}/"},
                error_message="Scan still processing. Check the result URL directly.",
            )
        except httpx.HTTPStatusError as e:
            return ServiceResult(source="urlscan", status="error", error_message=str(e))
        except Exception as e:
            return ServiceResult(source="urlscan", status="error", error_message=f"Request failed: {e}")


def _parse_result(payload: dict, result_url: str) -> ServiceResult:
    verdicts = payload.get("verdicts", {})
    overall = verdicts.get("overall", {})
    page = payload.get("page", {})
    task = payload.get("task", {})
    lists = payload.get("lists", {})

    data = {
        "verdict_score": overall.get("score", 0),
        "verdict_malicious": overall.get("malicious", False),
        "verdict_tags": overall.get("tags", []),
        "page_title": page.get("title"),
        "page_url": page.get("url"),
        "page_ip": page.get("ip"),
        "page_country": page.get("country"),
        "screenshot_url": task.get("screenshotURL"),
        "report_url": result_url,
        "domains": lists.get("domains", [])[:10],
        "ips": lists.get("ips", [])[:10],
    }
    return ServiceResult(source="urlscan", status="ok", data=data)
