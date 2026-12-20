import pytest
from app.core.errors import InvalidDomainError
from app.core.validation import normalize_and_validate_domain


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.org", "example.org"),
        ("  EXAMPLE.ORG. ", "example.org"),
        ("https://wikipedia.org/", "wikipedia.org"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_valid_domains(raw: str, expected: str) -> None:
    assert normalize_and_validate_domain(raw) == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "   ",
        "localhost",
        "test.local",
        "127.0.0.1",
        "192.168.1.1",
        "https://example.org/admin/login",
        "user:pass@example.org",
        "not_a_domain",
        "-badlabel.example.org",
        "example.123",
    ],
)
def test_invalid_domains(invalid: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_and_validate_domain(invalid)
