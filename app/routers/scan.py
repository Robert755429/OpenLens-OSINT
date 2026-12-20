import asyncio
from fastapi import APIRouter, Depends, Request
from app.config import Settings, get_settings
from app.core.demo_data import get_demo_scan_result
from app.core.rate_limit import InMemoryRateLimiter
from app.core.ssrf_guard import assert_domain_resolves_to_public_ip
from app.core.validation import normalize_and_validate_domain
from app.models.schemas import CtResult, HeadersResult, ScanRequest, ScanResult
from app.services.ct_service import collect_ct_subdomains
from app.services.dns_service import collect_dns_records
from app.services.headers_service import collect_http_security_headers
from app.services.scoring_service import compute_passive_posture_score

router = APIRouter(prefix="/api", tags=["scan"])


def get_rate_limiter(request: Request) -> InMemoryRateLimiter:
    return request.app.state.rate_limiter


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@router.post("/scan", response_model=ScanResult)
async def scan_domain(
    payload: ScanRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    limiter: InMemoryRateLimiter = Depends(get_rate_limiter),
) -> ScanResult:
    limiter.check(_get_client_ip(request))
    domain = normalize_and_validate_domain(payload.domain)

    # Modalità Demo esplicita da configurazione
    if settings.demo_mode:
        demo = get_demo_scan_result(domain)
        if demo:
            return demo
        return ScanResult(
            domain=domain,
            mode="demo",
            passive_only=True,
            dns={"errors": ["Modalità DEMO_MODE attiva: usa uno dei domini preset per dati simulati."]},
            ct=CtResult(source_status="demo", note="Modalità DEMO_MODE attiva."),
            headers=HeadersResult(source_status="demo", note="Modalità DEMO_MODE attiva."),
            score=compute_passive_posture_score(
                dns=ScanResult.model_construct(dns={}).dns if False else __import__("app.models.schemas", fromlist=["DnsRecords"]).DnsRecords(),
                headers=HeadersResult(),
            ),
            warnings=["DEMO_MODE è abilitato: nessuna chiamata di rete esterna eseguita."],
        )

    dns_data = await collect_dns_records(domain, timeout_seconds=settings.dns_timeout_seconds)

    # Controllo anti-SSRF su eventuali IP risolti
    resolved_ips = [*dns_data.a, *dns_data.aaaa]
    assert_domain_resolves_to_public_ip(domain, resolved_ips=resolved_ips)

    http_client = request.app.state.http_client
    ct_data, headers_data = await asyncio.gather(
        collect_ct_subdomains(
            domain=domain,
            client=http_client,
            timeout_seconds=settings.ct_timeout_seconds,
            max_subdomains=settings.max_ct_subdomains,
        ),
        collect_http_security_headers(
            domain=domain,
            client=http_client,
            timeout_seconds=settings.http_timeout_seconds,
        ),
    )

    warnings: list[str] = []
    if dns_data.errors:
        warnings.extend(dns_data.errors)
    if ct_data.source_status in ("timeout", "error") and ct_data.note:
        warnings.append(ct_data.note)
    if headers_data.source_status in ("timeout", "error") and headers_data.note:
        warnings.append(headers_data.note)

    # Fallback demo opzionale se entrambe le fonti HTTP/CT falliscono e il dominio è un preset
    if (
        payload.allow_demo_fallback
        and ct_data.source_status != "ok"
        and headers_data.source_status != "ok"
    ):
        demo_fallback = get_demo_scan_result(domain)
        if demo_fallback:
            demo_fallback.mode = "partial"
            demo_fallback.warnings = [
                "Fonti esterne lente o non raggiungibili: visualizzati dati dimostrativi di supporto per il dominio preset."
            ]
            return demo_fallback

    score = compute_passive_posture_score(dns_data, headers_data)
    mode = "partial" if warnings else "live"

    return ScanResult(
        domain=domain,
        mode=mode,
        passive_only=True,
        dns=dns_data,
        ct=ct_data,
        headers=headers_data,
        score=score,
        warnings=warnings,
    )
