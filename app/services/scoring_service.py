from app.models.schemas import DnsRecords, HeadersResult, ScoreBreakdown, ScoreRuleItem


def compute_passive_posture_score(dns: DnsRecords, headers: HeadersResult) -> ScoreBreakdown:
    """
    Calcola un punteggio educativo trasparente (0-100) basato esclusivamente
    su evidenze raccolte in modo passivo (DNS, SPF/DMARC, header HTTP di sicurezza).
    """
    items: list[ScoreRuleItem] = []

    # 1. Risoluzione DNS (15 pt)
    has_ip = bool(dns.a or dns.aaaa)
    items.append(
        ScoreRuleItem(
            rule_id="dns_resolution",
            label="Risoluzione DNS (A / AAAA)",
            points=15 if has_ip else 0,
            max_points=15,
            passed=has_ip,
            detail="Trovati record IPv4/IPv6 pubblici." if has_ip else "Nessun record A o AAAA trovato.",
        )
    )

    # 2. Record SPF (15 pt)
    has_spf = bool(dns.spf)
    items.append(
        ScoreRuleItem(
            rule_id="spf_record",
            label="Record SPF (autenticazione mittente email)",
            points=15 if has_spf else 0,
            max_points=15,
            passed=has_spf,
            detail=f"SPF rilevato: {dns.spf}" if dns.spf else "Nessun record v=spf1 trovato nei TXT.",
        )
    )

    # 3. Record DMARC (20 pt)
    dmarc_pts = 0
    dmarc_passed = False
    dmarc_detail = "Nessun record _dmarc trovato."
    if dns.dmarc:
        dmarc_passed = True
        lower_dmarc = dns.dmarc.lower()
        if "p=reject" in lower_dmarc or "p=quarantine" in lower_dmarc:
            dmarc_pts = 20
            dmarc_detail = f"DMARC attivo con policy di protezione ({dns.dmarc})."
        else:
            dmarc_pts = 10
            dmarc_detail = f"DMARC presente in modalità monitoraggio ({dns.dmarc})."
    items.append(
        ScoreRuleItem(
            rule_id="dmarc_record",
            label="Record DMARC (policy anti-spoofing email)",
            points=dmarc_pts,
            max_points=20,
            passed=dmarc_passed,
            detail=dmarc_detail,
        )
    )

    header_map = {c.name.lower(): c for c in headers.checks}

    # 4. HSTS (15 pt)
    hsts = header_map.get("strict-transport-security")
    hsts_ok = bool(hsts and hsts.present)
    items.append(
        ScoreRuleItem(
            rule_id="hsts_header",
            label="Header Strict-Transport-Security (HSTS)",
            points=15 if hsts_ok else 0,
            max_points=15,
            passed=hsts_ok,
            detail="HSTS presente." if hsts_ok else "HSTS assente o non rilevato.",
        )
    )

    # 5. Content-Security-Policy (15 pt)
    csp = header_map.get("content-security-policy")
    csp_ok = bool(csp and csp.present)
    items.append(
        ScoreRuleItem(
            rule_id="csp_header",
            label="Header Content-Security-Policy (CSP)",
            points=15 if csp_ok else 0,
            max_points=15,
            passed=csp_ok,
            detail="CSP presente." if csp_ok else "CSP assente o non rilevata.",
        )
    )

    # 6. Altri header chiave: X-Frame-Options, X-Content-Type-Options, Referrer-Policy (20 pt)
    secondary_names = ["x-frame-options", "x-content-type-options", "referrer-policy"]
    present_count = sum(1 for name in secondary_names if header_map.get(name) and header_map[name].present)
    sec_pts = round((present_count / len(secondary_names)) * 20)
    items.append(
        ScoreRuleItem(
            rule_id="secondary_headers",
            label="Header aggiuntivi (X-Frame-Options, nosniff, Referrer-Policy)",
            points=sec_pts,
            max_points=20,
            passed=present_count == len(secondary_names),
            detail=f"{present_count} su {len(secondary_names)} header di sicurezza rilevati.",
        )
    )

    total_score = max(0, min(100, sum(i.points for i in items)))

    if total_score >= 80:
        grade = "A"
        summary = "Postura passiva solida: buone difese DNS/email e header HTTPS ben configurati."
    elif total_score >= 65:
        grade = "B"
        summary = "Postura buona con margini di miglioramento su alcuni header o policy email."
    elif total_score >= 45:
        grade = "C"
        summary = "Postura intermedia: sono presenti alcune basi ma mancano protezioni importanti."
    elif total_score >= 25:
        grade = "D"
        summary = "Postura debole: molte difese passive risultano assenti o non rilevate."
    else:
        grade = "E"
        summary = "Postura minima o dati parziali: verifica i dettagli delle singole voci."

    return ScoreBreakdown(
        score=total_score,
        grade=grade,
        summary=summary,
        items=items,
    )
