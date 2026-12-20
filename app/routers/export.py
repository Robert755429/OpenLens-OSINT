import html
import json
from fastapi import APIRouter, Response
from app.models.schemas import ExportRequest, ScanResult

router = APIRouter(prefix="/api", tags=["export"])


def _to_markdown(res: ScanResult) -> str:
    lines = [
        f"# Report OSINT Passivo — {res.domain}",
        "",
        f"- **Data scansione (UTC):** {res.scanned_at}",
        f"- **Modalità:** {res.mode}",
        f"- **Passive Posture Score:** {res.score.score}/100 (Grado {res.score.grade})",
        f"- **Sintesi:** {res.score.summary}",
        "",
        "## Record DNS Pubblici",
        f"- **A:** {', '.join(res.dns.a) or 'Nessuno'}",
        f"- **AAAA:** {', '.join(res.dns.aaaa) or 'Nessuno'}",
        f"- **MX:** {', '.join(res.dns.mx) or 'Nessuno'}",
        f"- **NS:** {', '.join(res.dns.ns) or 'Nessuno'}",
        f"- **SPF:** {res.dns.spf or 'Assente'}",
        f"- **DMARC:** {res.dns.dmarc or 'Assente'}",
        "",
        "## Header HTTP di Sicurezza",
    ]
    for chk in res.headers.checks:
        stato = f"Presente (`{chk.value}`)" if chk.present else "Assente"
        lines.append(f"- **{chk.name}:** {stato} — {chk.recommendation}")

    lines.extend(["", "## Certificate Transparency (Nomi pubblici rilevati)"])
    if res.ct.subdomains:
        for sub in res.ct.subdomains:
            lines.append(f"- {sub}")
    else:
        lines.append("- Nessun nome rilevato o fonte non disponibile.")

    lines.extend(
        [
            "",
            "---",
            "*Nota didattica: analisi svolta esclusivamente tramite fonti pubbliche passive (OSINT passivo).* ",
        ]
    )
    return "\n".join(lines)


def _to_html(res: ScanResult) -> str:
    d = html.escape(res.domain)
    rows_headers = "".join(
        f"<tr><td>{html.escape(c.name)}</td><td>{'Sì' if c.present else 'No'}</td>"
        f"<td><code>{html.escape(c.value or '-')}</code></td><td>{html.escape(c.recommendation)}</td></tr>"
        for c in res.headers.checks
    )
    subs_html = "".join(f"<li>{html.escape(s)}</li>" for s in res.ct.subdomains) or "<li>Nessun dato</li>"

    return f"""<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="utf-8" />
  <title>Report OpenLens OSINT - {d}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #0f172a; line-height: 1.5; }}
    h1, h2 {{ color: #0f172a; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 0.75rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem; text-align: left; font-size: 0.9rem; }}
    th {{ background: #f1f5f9; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>Report OSINT Passivo — {d}</h1>
  <p><strong>Passive Posture Score:</strong> {res.score.score}/100 (Grado {html.escape(res.score.grade)}) — {html.escape(res.score.summary)}</p>
  <h2>DNS &amp; Email Security</h2>
  <ul>
    <li><strong>A:</strong> {html.escape(', '.join(res.dns.a) or 'Nessuno')}</li>
    <li><strong>AAAA:</strong> {html.escape(', '.join(res.dns.aaaa) or 'Nessuno')}</li>
    <li><strong>MX:</strong> {html.escape(', '.join(res.dns.mx) or 'Nessuno')}</li>
    <li><strong>NS:</strong> {html.escape(', '.join(res.dns.ns) or 'Nessuno')}</li>
    <li><strong>SPF:</strong> <code>{html.escape(res.dns.spf or 'Assente')}</code></li>
    <li><strong>DMARC:</strong> <code>{html.escape(res.dns.dmarc or 'Assente')}</code></li>
  </ul>
  <h2>Header HTTP di Sicurezza</h2>
  <table>
    <thead><tr><th>Header</th><th>Presente</th><th>Valore</th><th>Indicazione</th></tr></thead>
    <tbody>{rows_headers}</tbody>
  </table>
  <h2>Certificate Transparency ({res.ct.total_found} totali)</h2>
  <ul>{subs_html}</ul>
</body>
</html>"""


@router.post("/export")
async def export_report(payload: ExportRequest) -> Response:
    safe_domain = payload.result.domain.replace(".", "_")
    if payload.format == "json":
        content = json.dumps(payload.result.model_dump(), indent=2, ensure_ascii=False)
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="openlens-{safe_domain}.json"'},
        )

    if payload.format == "html":
        content = _to_html(payload.result)
        return Response(
            content=content,
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="openlens-{safe_domain}.html"'},
        )

    content = _to_markdown(payload.result)
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="openlens-{safe_domain}.md"'},
    )
