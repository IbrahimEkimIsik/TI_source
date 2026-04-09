import asyncio

from fastapi import APIRouter, HTTPException

from models.schemas import AnalyzeRequest, AnalyzeResponse, ServiceResult
from services import abuseipdb, urlscan, virustotal
from services.detector import detect

router = APIRouter()


def _compute_threat_score(input_type: str, results: list[ServiceResult]) -> tuple[int, str, int]:
    """Returns (threat_score, verdict, confidence)."""
    results_by_source = {r.source: r for r in results}

    vt = results_by_source.get("virustotal")
    abuse = results_by_source.get("abuseipdb")
    us = results_by_source.get("urlscan")

    scores: list[tuple[float, float]] = []  # (score, weight)

    # VirusTotal
    if vt and vt.status == "ok" and vt.data:
        total = vt.data.get("total_engines", 0)
        malicious = vt.data.get("malicious", 0)
        suspicious = vt.data.get("suspicious", 0)
        if total > 0:
            vt_score = ((malicious + suspicious * 0.5) / total) * 100
            scores.append((vt_score, 0.6))

    # AbuseIPDB
    if abuse and abuse.status == "ok" and abuse.data:
        abuse_score = abuse.data.get("abuse_confidence_score", 0)
        scores.append((float(abuse_score), 0.4))

    # urlscan
    if us and us.status == "ok" and us.data:
        us_score = us.data.get("verdict_score", 0)
        us_malicious = us.data.get("verdict_malicious", False)
        # urlscan score can be 0 even when flagged malicious
        effective_score = max(us_score, 100 if us_malicious else 0)
        scores.append((float(effective_score), 0.35))

    if not scores:
        return 0, "unknown", 0

    total_weight = sum(w for _, w in scores)
    weighted_sum = sum(s * w for s, w in scores)
    threat_score = int(weighted_sum / total_weight)
    threat_score = max(0, min(100, threat_score))

    if threat_score >= 70:
        verdict = "malicious"
        confidence = threat_score
    elif threat_score >= 25:
        verdict = "suspicious"
        confidence = threat_score
    else:
        verdict = "clean"
        confidence = 100 - threat_score

    return threat_score, verdict, confidence


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest):
    value = request.value.strip()

    try:
        input_type = detect(value)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    results: list[ServiceResult] = []

    if input_type == "ip":
        vt_task = virustotal.check_ip(value)
        abuse_task = abuseipdb.check_ip(value)
        vt_result, abuse_result = await asyncio.gather(vt_task, abuse_task)
        results.extend([vt_result, abuse_result])

    elif input_type == "hash":
        vt_result = await virustotal.check_hash(value)
        results.append(vt_result)

    elif input_type == "domain":
        vt_task = virustotal.check_domain(value)
        urlscan_task = urlscan.scan_url(f"https://{value}")
        vt_result, us_result = await asyncio.gather(vt_task, urlscan_task)
        results.extend([vt_result, us_result])

    elif input_type == "url":
        vt_task = virustotal.check_url(value)
        urlscan_task = urlscan.scan_url(value)
        vt_result, us_result = await asyncio.gather(vt_task, urlscan_task)
        results.extend([vt_result, us_result])

    threat_score, verdict, confidence = _compute_threat_score(input_type, results)

    return AnalyzeResponse(
        input_value=value,
        input_type=input_type,
        verdict=verdict,
        confidence=confidence,
        threat_score=threat_score,
        results=results,
    )
