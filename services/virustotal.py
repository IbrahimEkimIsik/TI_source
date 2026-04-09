import base64
from typing import Any

import httpx

from config import settings
from models.schemas import ServiceResult

BASE_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = 20.0


def _headers() -> dict[str, str]:
    return {"x-apikey": settings.virustotal_api_key}


def _parse_stats(attributes: dict) -> dict[str, Any]:
    stats = attributes.get("last_analysis_stats", {})
    results = attributes.get("last_analysis_results", {})
    malicious_engines = [
        {"engine": name, "result": r.get("result")}
        for name, r in results.items()
        if r.get("category") == "malicious"
    ]
    total = sum(stats.values()) if stats else 0
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "total_engines": total,
        "detection_ratio": f"{malicious}/{total}" if total else "N/A",
        "flagged_engines": malicious_engines[:10],
        "last_analysis_date": attributes.get("last_analysis_date"),
    }


async def check_ip(ip: str) -> ServiceResult:
    if not settings.virustotal_enabled:
        return ServiceResult(source="virustotal", status="disabled", error_message="API key not configured")
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        try:
            resp = await client.get(f"{BASE_URL}/ip_addresses/{ip}", headers=_headers())
            if resp.status_code == 404:
                return ServiceResult(source="virustotal", status="not_found")
            if resp.status_code == 429:
                return ServiceResult(source="virustotal", status="error", error_message="Rate limit reached")
            resp.raise_for_status()
            attr = resp.json()["data"]["attributes"]
            data = _parse_stats(attr)
            data["country"] = attr.get("country")
            data["asn"] = attr.get("asn")
            data["as_owner"] = attr.get("as_owner")
            data["network"] = attr.get("network")
            data["report_url"] = f"https://www.virustotal.com/gui/ip-address/{ip}"
            return ServiceResult(source="virustotal", status="ok", data=data)
        except httpx.HTTPStatusError as e:
            return ServiceResult(source="virustotal", status="error", error_message=str(e))
        except Exception as e:
            return ServiceResult(source="virustotal", status="error", error_message=f"Request failed: {e}")


async def check_hash(file_hash: str) -> ServiceResult:
    if not settings.virustotal_enabled:
        return ServiceResult(source="virustotal", status="disabled", error_message="API key not configured")
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        try:
            resp = await client.get(f"{BASE_URL}/files/{file_hash}", headers=_headers())
            if resp.status_code == 404:
                return ServiceResult(source="virustotal", status="not_found")
            if resp.status_code == 429:
                return ServiceResult(source="virustotal", status="error", error_message="Rate limit reached")
            resp.raise_for_status()
            attr = resp.json()["data"]["attributes"]
            data = _parse_stats(attr)
            data["file_type"] = attr.get("type_description") or attr.get("magic")
            data["file_size"] = attr.get("size")
            data["names"] = attr.get("names", [])[:5]
            data["md5"] = attr.get("md5")
            data["sha1"] = attr.get("sha1")
            data["sha256"] = attr.get("sha256")
            data["report_url"] = f"https://www.virustotal.com/gui/file/{file_hash}"
            return ServiceResult(source="virustotal", status="ok", data=data)
        except httpx.HTTPStatusError as e:
            return ServiceResult(source="virustotal", status="error", error_message=str(e))
        except Exception as e:
            return ServiceResult(source="virustotal", status="error", error_message=f"Request failed: {e}")


async def check_domain(domain: str) -> ServiceResult:
    if not settings.virustotal_enabled:
        return ServiceResult(source="virustotal", status="disabled", error_message="API key not configured")
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        try:
            resp = await client.get(f"{BASE_URL}/domains/{domain}", headers=_headers())
            if resp.status_code == 404:
                return ServiceResult(source="virustotal", status="not_found")
            if resp.status_code == 429:
                return ServiceResult(source="virustotal", status="error", error_message="Rate limit reached")
            resp.raise_for_status()
            attr = resp.json()["data"]["attributes"]
            data = _parse_stats(attr)
            data["registrar"] = attr.get("registrar")
            data["creation_date"] = attr.get("creation_date")
            data["categories"] = attr.get("categories", {})
            data["report_url"] = f"https://www.virustotal.com/gui/domain/{domain}"
            return ServiceResult(source="virustotal", status="ok", data=data)
        except httpx.HTTPStatusError as e:
            return ServiceResult(source="virustotal", status="error", error_message=str(e))
        except Exception as e:
            return ServiceResult(source="virustotal", status="error", error_message=f"Request failed: {e}")


async def check_url(url: str) -> ServiceResult:
    if not settings.virustotal_enabled:
        return ServiceResult(source="virustotal", status="disabled", error_message="API key not configured")
    url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        try:
            resp = await client.get(f"{BASE_URL}/urls/{url_id}", headers=_headers())
            if resp.status_code == 404:
                # URL not in VT database — submit it
                submit = await client.post(
                    f"{BASE_URL}/urls",
                    headers=_headers(),
                    data={"url": url},
                )
                if submit.status_code in (200, 201):
                    return ServiceResult(
                        source="virustotal",
                        status="not_found",
                        error_message="URL submitted for analysis. Re-check in a few minutes.",
                    )
                return ServiceResult(source="virustotal", status="not_found")
            if resp.status_code == 429:
                return ServiceResult(source="virustotal", status="error", error_message="Rate limit reached")
            resp.raise_for_status()
            attr = resp.json()["data"]["attributes"]
            data = _parse_stats(attr)
            data["final_url"] = attr.get("last_final_url") or url
            data["title"] = attr.get("title")
            data["report_url"] = f"https://www.virustotal.com/gui/url/{url_id}"
            return ServiceResult(source="virustotal", status="ok", data=data)
        except httpx.HTTPStatusError as e:
            return ServiceResult(source="virustotal", status="error", error_message=str(e))
        except Exception as e:
            return ServiceResult(source="virustotal", status="error", error_message=f"Request failed: {e}")
