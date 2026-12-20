from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from app.main import app
from app.models.schemas import CtResult, DnsRecords, HeadersResult, SecurityHeaderCheck


def test_health_endpoint() -> None:
    with TestClient(app) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["passive_only"] is True


def test_scan_and_export_endpoints_mocked() -> None:
    fake_dns = DnsRecords(a=["93.184.216.34"], spf="v=spf1 -all", dmarc="v=DMARC1; p=reject")
    fake_ct = CtResult(subdomains=["example.org", "www.example.org"], total_found=2, source_status="ok")
    fake_headers = HeadersResult(
        final_url="https://example.org/",
        status_code=200,
        checks=[
            SecurityHeaderCheck(name="Strict-Transport-Security", present=True, value="max-age=31536000", recommendation="ok"),
            SecurityHeaderCheck(name="Content-Security-Policy", present=False, recommendation="add"),
            SecurityHeaderCheck(name="X-Frame-Options", present=False, recommendation="add"),
            SecurityHeaderCheck(name="X-Content-Type-Options", present=True, value="nosniff", recommendation="ok"),
            SecurityHeaderCheck(name="Referrer-Policy", present=False, recommendation="add"),
        ],
        source_status="ok",
    )

    with (
        patch("app.routers.scan.collect_dns_records", new=AsyncMock(return_value=fake_dns)),
        patch("app.routers.scan.collect_ct_subdomains", new=AsyncMock(return_value=fake_ct)),
        patch("app.routers.scan.collect_http_security_headers", new=AsyncMock(return_value=fake_headers)),
        TestClient(app) as client,
    ):
        scan_resp = client.post("/api/scan", json={"domain": "example.org"})
        assert scan_resp.status_code == 200
        scan_json = scan_resp.json()
        assert scan_json["domain"] == "example.org"
        assert scan_json["score"]["score"] > 0

        exp_resp = client.post("/api/export", json={"format": "markdown", "result": scan_json})
        assert exp_resp.status_code == 200
        assert "Report OSINT Passivo" in exp_resp.text


def test_scan_rejects_private_ip_domain() -> None:
    fake_dns = DnsRecords(a=["192.168.1.50"])
    with (
        patch("app.routers.scan.collect_dns_records", new=AsyncMock(return_value=fake_dns)),
        TestClient(app) as client,
    ):
        resp = client.post("/api/scan", json={"domain": "router.localtest.me"})
        assert resp.status_code == 400
        assert resp.json()["error"] == "BLOCKED_TARGET"
