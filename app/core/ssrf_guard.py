import ipaddress
import socket
from app.core.errors import BlockedTargetError


def is_ip_public(ip_str: str) -> bool:
    """Restituisce True solo se l'indirizzo IP è globalmente instradabile e non locale/riservato."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return False

    return True


def assert_domain_resolves_to_public_ip(domain: str, resolved_ips: list[str] | None = None) -> list[str]:
    """
    Verifica che il dominio risolva verso IP pubblici.
    Se resolved_ips è fornito (es. dai record A/AAAA già interrogati), lo controlla;
    altrimenti esegue una risoluzione DNS tramite socket.getaddrinfo.
    """
    ips_to_check: list[str] = list(resolved_ips) if resolved_ips is not None else []

    if not ips_to_check:
        try:
            infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return []
        for info in infos:
            sockaddr = info[4]
            if sockaddr and sockaddr[0]:
                ip_val = str(sockaddr[0]).split("%", 1)[0]
                if ip_val not in ips_to_check:
                    ips_to_check.append(ip_val)

    if not ips_to_check:
        return []

    for ip_val in ips_to_check:
        if not is_ip_public(ip_val):
            raise BlockedTargetError(
                f"Il dominio '{domain}' risolve verso un indirizzo non pubblico ({ip_val})."
            )

    return ips_to_check
