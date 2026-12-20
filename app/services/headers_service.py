import httpx
from app.models.schemas import HeadersResult, SecurityHeaderCheck

SECURITY_HEADER_SPECS: list[tuple[str, str]] = [
    (
        "Strict-Transport-Security",
        "Imposta HSTS per indicare ai browser di usare sempre HTTPS.",
    ),
    (
        "Content-Security-Policy",
        "Limita le origini di script, stili e risorse per ridurre il rischio XSS.",
    ),
    (
        "X-Frame-Options",
        "Controlla se la pagina può essere incorporata in frame/iframe (anti-clickjacking).",
    ),
    (
        "X-Content-Type-Options",
        "Imposta nosniff per evitare che il browser interpreti tipi MIME diversi da quelli dichiarati.",
    ),
    (
        "Referrer-Policy",
        "Controlla quante informazioni di provenienza (Referrer) vengono inviate ad altri siti.",
    ),
]


def _build_checks(headers_map: dict[str, str]) -> list[SecurityHeaderCheck]:
    checks: list[SecurityHeaderCheck] = []
    for header_name, recommendation in SECURITY_HEADER_SPECS:
        val = headers_map.get(header_name.lower())
        checks.append(
            SecurityHeaderCheck(
                name=header_name,
                present=val is not None and len(val.strip()) > 0,
                value=val,
                recommendation=recommendation,
            )
        )
    return checks


async def collect_http_security_headers(
    domain: str,
    client: httpx.AsyncClient,
    timeout_seconds: float = 4.0,
) -> HeadersResult:
    """
    Effettua una richiesta passiva di sola lettura (HEAD, con fallback GET se necessario)
    verso HTTPS e analizza i principali header HTTP di sicurezza.
    """
    target_url = f"https://{domain}/"
    response: httpx.Response | None = None

    try:
        response = await client.head(target_url, follow_redirects=True, timeout=timeout_seconds)
        # Alcuni server rispondono 405 Method Not Allowed a HEAD
        if response.status_code == 405:
            response = await client.get(target_url, follow_redirects=True, timeout=timeout_seconds)
    except httpx.TimeoutException:
        return HeadersResult(
            final_url=target_url,
            status_code=None,
            checks=_build_checks({}),
            source_status="timeout",
            note="Timeout durante la lettura degli header HTTP.",
        )
    except httpx.HTTPError as exc:
        return HeadersResult(
            final_url=target_url,
            status_code=None,
            checks=_build_checks({}),
            source_status="error",
            note=f"Impossibile leggere gli header HTTP ({exc.__class__.__name__}).",
        )

    normalized_headers = {k.lower(): v for k, v in response.headers.items()}
    return HeadersResult(
        final_url=str(response.url),
        status_code=response.status_code,
        checks=_build_checks(normalized_headers),
        source_status="ok",
        note=f"Risposta HTTP {response.status_code} ricevuta.",
    )
