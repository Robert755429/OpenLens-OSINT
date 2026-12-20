from app.models.schemas import DnsRecords, HeadersResult, SecurityHeaderCheck
from app.services.scoring_service import compute_passive_posture_score


def test_full_score_when_all_checks_pass() -> None:
    dns = DnsRecords(
        a=["93.184.216.34"],
        spf="v=spf1 -all",
        dmarc="v=DMARC1; p=reject",
    )
    headers = HeadersResult(
        checks=[
            SecurityHeaderCheck(name="Strict-Transport-Security", present=True, value="max-age=31536000", recommendation="ok"),
            SecurityHeaderCheck(name="Content-Security-Policy", present=True, value="default-src 'self'", recommendation="ok"),
            SecurityHeaderCheck(name="X-Frame-Options", present=True, value="DENY", recommendation="ok"),
            SecurityHeaderCheck(name="X-Content-Type-Options", present=True, value="nosniff", recommendation="ok"),
            SecurityHeaderCheck(name="Referrer-Policy", present=True, value="strict-origin", recommendation="ok"),
        ]
    )
    breakdown = compute_passive_posture_score(dns, headers)
    assert breakdown.score == 100
    assert breakdown.grade == "A"


def test_zero_score_when_nothing_present() -> None:
    dns = DnsRecords()
    headers = HeadersResult(
        checks=[
            SecurityHeaderCheck(name="Strict-Transport-Security", present=False, recommendation="add"),
            SecurityHeaderCheck(name="Content-Security-Policy", present=False, recommendation="add"),
            SecurityHeaderCheck(name="X-Frame-Options", present=False, recommendation="add"),
            SecurityHeaderCheck(name="X-Content-Type-Options", present=False, recommendation="add"),
            SecurityHeaderCheck(name="Referrer-Policy", present=False, recommendation="add"),
        ]
    )
    breakdown = compute_passive_posture_score(dns, headers)
    assert breakdown.score == 0
    assert breakdown.grade == "E"
