# OpenLens OSINT

Applicazione web educativa in **Python + FastAPI** per dimostrare la **ricognizione passiva (OSINT passivo)** su domini pubblici in classe (scuole superiori).

## Caratteristiche principali
- **Solo fonti pubbliche passive:** record DNS (`A`, `AAAA`, `MX`, `NS`, `TXT` per SPF/DMARC), log pubblici di Certificate Transparency (`crt.sh`) e header HTTP di sicurezza.
- **Sicurezza e limiti integrati:** validazione rigorosa del dominio, protezione anti-SSRF su IP privati/loopback/link-local, timeout brevi e rate-limiting per IP in memoria.
- **Pensata per Render Free:** singolo servizio web senza database esterno, `httpx.AsyncClient` condiviso nel `lifespan` e **Modalità Demo / Offline** per lezioni senza intoppi.
- **Esportazione report:** scaricamento del risultato in **JSON**, **Markdown** o **HTML**.

## Avvio rapido in locale (2 minuti)
```bash
python -m venv .venv
source .venv/bin/activate   # Su Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest
uvicorn app.main:app --reload --port 8000
