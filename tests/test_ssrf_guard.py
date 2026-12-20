import pytest
from app.core.errors import BlockedTargetError
from app.core.ssrf_guard import assert_domain_resolves_to_public_ip, is_ip_public


@pytest.mark.parametrize(
    "ip",
    ["8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
)
def test_public_ips_allowed(ip: str) -> None:
    assert is_ip_public(ip) is True
    assert assert_domain_resolves_to_public_ip("example.org", resolved_ips=[ip]) == [ip]


@pytest.mark.parametrize(
    "ip",
    ["127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.10", "169.254.169.254", "::1", "fc00::1"],
)
def test_private_or_loopback_ips_blocked(ip: str) -> None:
    assert is_ip_public(ip) is False
    with pytest.raises(BlockedTargetError):
        assert_domain_resolves_to_public_ip("internal.example.org", resolved_ips=[ip])
