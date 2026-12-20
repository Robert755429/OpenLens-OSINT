import asyncio
import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver
from app.models.schemas import DnsRecords


def _clean_txt_value(rdata_strings: list[bytes]) -> str:
    return "".join(part.decode("utf-8", errors="replace") for part in rdata_strings).strip()


async def _query_rrset(resolver: dns.asyncresolver.Resolver, qname: str, rdtype: str) -> list[str]:
    empty_answer_exc = getattr(dns.asyncresolver, "EmptyAnswer", None)
    ignored_excs: tuple[type[BaseException], ...] = (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        *(
            (empty_answer_exc,)
            if isinstance(empty_answer_exc, type) and issubclass(empty_answer_exc, BaseException)
            else ()
        ),
    )

    try:
        ans = await resolver.resolve(qname, rdtype)
    except ignored_excs:
        return []
    except dns.exception.DNSException as exc:
        raise RuntimeError(f"Errore query {rdtype} per {qname}: {exc}") from exc

    values: list[str] = []
    for item in ans:
        if rdtype == "A" or rdtype == "AAAA":
            val = item.address
        elif rdtype == "MX":
            val = f"{item.preference} {str(item.exchange).rstrip('.')}"
        elif rdtype == "NS":
            val = str(item.target).rstrip(".")
        elif rdtype == "TXT":
            val = _clean_txt_value(getattr(item, "strings", []))
        else:
            val = item.to_text()

        if val and val not in values:
            values.append(val)
    return values


async def collect_dns_records(domain: str, timeout_seconds: float = 3.0) -> DnsRecords:
    """Raccoglie in modo asincrono i record DNS pubblici A, AAAA, MX, NS e TXT (SPF/DMARC)."""
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = timeout_seconds
    resolver.timeout = timeout_seconds

    tasks = {
        "a": _query_rrset(resolver, domain, "A"),
        "aaaa": _query_rrset(resolver, domain, "AAAA"),
        "mx": _query_rrset(resolver, domain, "MX"),
        "ns": _query_rrset(resolver, domain, "NS"),
        "txt": _query_rrset(resolver, domain, "TXT"),
        "dmarc_txt": _query_rrset(resolver, f"_dmarc.{domain}", "TXT"),
    }

    gathered = await asyncio.gather(*tasks.values(), return_exceptions=True)
    results: dict[str, list[str] | Exception] = dict(zip(tasks.keys(), gathered))

    errors: list[str] = []

    def extract_list(key: str) -> list[str]:
        val = results[key]
        if isinstance(val, Exception):
            errors.append(str(val))
            return []
        return val

    a_records = extract_list("a")
    aaaa_records = extract_list("aaaa")
    mx_records = extract_list("mx")
    ns_records = extract_list("ns")
    txt_records = extract_list("txt")
    dmarc_candidates = extract_list("dmarc_txt")

    spf_record = next((t for t in txt_records if t.lower().startswith("v=spf1")), None)
    dmarc_record = next((t for t in dmarc_candidates if "v=dmarc1" in t.lower()), None)

    return DnsRecords(
        a=a_records,
        aaaa=aaaa_records,
        mx=mx_records,
        ns=ns_records,
        txt=txt_records,
        spf=spf_record,
        dmarc=dmarc_record,
        errors=errors,
    )
