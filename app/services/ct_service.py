import httpx
from app.models.schemas import CtResult


async def collect_ct_subdomains(
    domain: str,
    client: httpx.AsyncClient,
    timeout_seconds: float = 4.0,
    max_subdomains: int = 40,
) -> CtResult:
    """
    Interroga i log pubblici di Certificate Transparency (crt.sh) con timeout breve
    e restituzione ordinata e deduplicata dei nomi host associati.
    """
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}

    try:
        response = await client.get(url, params=params, timeout=timeout_seconds)
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return CtResult(
            subdomains=[],
            total_found=0,
            truncated=False,
            source_status="timeout",
            note="crt.sh ha impiegato troppo tempo a rispondere (timeout breve per preservare la reattività).",
        )
    except (httpx.HTTPError, ValueError) as exc:
        return CtResult(
            subdomains=[],
            total_found=0,
            truncated=False,
            source_status="error",
            note=f"Servizio Certificate Transparency non disponibile al momento ({exc.__class__.__name__}).",
        )

    if not isinstance(payload, list):
        return CtResult(
            subdomains=[],
            total_found=0,
            truncated=False,
            source_status="error",
            note="Risposta non valida ricevuta da crt.sh.",
        )

    found: set[str] = set()
    suffix = f".{domain}"
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        name_value = entry.get("name_value")
        if not isinstance(name_value, str):
            continue
        for raw_line in name_value.splitlines():
            candidate = raw_line.strip().lower().lstrip("*.")
            if not candidate:
                continue
            if candidate == domain or candidate.endswith(suffix):
                found.add(candidate)

    ordered = sorted(found)
    total = len(ordered)
    truncated = total > max_subdomains
    limited = ordered[:max_subdomains]

    return CtResult(
        subdomains=limited,
        total_found=total,
        truncated=truncated,
        source_status="ok",
        note=f"Mostrati {len(limited)} su {total} nomi univoci nei log CT." if total else "Nessun certificato pubblico trovato.",
    )
