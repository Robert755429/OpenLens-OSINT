from unittest.mock import AsyncMock, patch
import httpx
import pytest
from app.models.schemas import DnsRecords
from app.services.ct_service import collect_ct_subdomains
from app.services.dns_service import collect_dns_records
from app.services.headers_service import collect_http_security_headers


@pytest.mark.asyncio
async def test_collect_dns_records_mocked() -> None:
    mock_dns = DnsRecords(
        a=["93.184.216.34"],
        aaaa=[],
        mx=["10 mail.example.org"],
        ns=["ns1.example.org"],
        txt=["v=spf1 -all"],
        spf="v=spf1 -all",
        dmarc="v=DMARC1; p=reject",
        errors=[],
    )
    with patch("app.services.dns_service.collect_dns_records", new=AsyncMock(return_value=mock_dns)):
        res = await collect_dns_records("example.org")
    assert res.spf == "v=spf1 -all"
    assert res.dmarc == "v=DMARC1; p=reject"


@pytest.mark.asyncio
async def test_ct_service_timeout_fallback_mocked() -> None:
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    mock_client.get.side_effect = httpx.TimeoutException("timed out")
    res = await collect_ct_subdomains("example.org", client=mock_client, timeout_seconds=1.0)
    assert res.source_status == "timeout"
    assert res.subdomains == []


@pytest.mark.asyncio
async def test_headers_service_mocked() -> None:
    req = httpx.Request("HEAD", "https://example.org/")
    resp = httpx.Response(
        200,
        headers={
            "Strict-Transport-Security": "max-age=63072000",
            "X-Content-Type-Options": "nosniff",
        },
        request=req,
    )
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    mock_client.head.return_value = resp

    res = await collect_http_security_headers("example.org", client=mock_client)
    assert res.status_code == 200
    by_name = {c.name: c for c in res.checks}
    assert by_name["Strict-Transport-Security"].present is True
    assert by_name["X-Content-Type-Options"].present is True
    assert by_name["Content-Security-Policy"].present is False
