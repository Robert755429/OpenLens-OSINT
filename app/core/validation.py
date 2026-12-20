import re
from urllib.parse import urlparse
from app.core.errors import InvalidDomainError

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IP_LIKE_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$")


def normalize_and_validate_domain(raw_value: str) -> str:
    """
    Valida e normalizza l'input in un nome di dominio pubblico ASCII (punycode/IDNA).
    Rifiuta URL completi con percorsi/credenziali non voluti, indirizzi IP diretti,
    localhost e caratteri non validi.
    """
    if not raw_value or not isinstance(raw_value, str):
        raise InvalidDomainError("Inserisci un nome di dominio valido.")

    candidate = raw_value.strip().lower()

    # Se l'utente incolla https://esempio.it/pagina, estraiamo solo l'host se senza path/query/auth
    if "://" in candidate:
        parsed = urlparse(candidate)
        if parsed.username or parsed.password:
            raise InvalidDomainError("Le credenziali nell'URL non sono consentite.")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise InvalidDomainError("Inserisci solo il nome di dominio (es. example.org), senza percorsi.")
        candidate = (parsed.hostname or "").strip().lower()

    if candidate.endswith("."):
        candidate = candidate[:-1]

    if not candidate or len(candidate) > 253:
        raise InvalidDomainError("Lunghezza del dominio non valida (massimo 253 caratteri).")

    if any(ch.isspace() for ch in candidate) or "/" in candidate or "\\" in candidate or ":" in candidate:
        raise InvalidDomainError("Il dominio contiene caratteri o separatori non validi.")

    if candidate == "localhost" or candidate.endswith(".localhost") or candidate.endswith(".local"):
        raise InvalidDomainError("I domini locali (.localhost, .local) non sono ammessi.")

    if _IP_LIKE_RE.match(candidate):
        raise InvalidDomainError("Inserisci un nome di dominio pubblico, non un indirizzo IP.")

    # Conversione IDN -> Punycode (A-label)
    try:
        ascii_domain = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidDomainError("Formato del dominio internazionale (IDN) non valido.") from exc

    if "." not in ascii_domain:
        raise InvalidDomainError("Inserisci un dominio completo con estensione (es. wikipedia.org).")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise InvalidDomainError("Dominio incompleto.")

    for label in labels:
        if not label or len(label) > 63 or not _DOMAIN_LABEL_RE.match(label):
            raise InvalidDomainError(f"Etichetta del dominio non valida: '{label}'.")

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        raise InvalidDomainError("Estensione del dominio (TLD) non valida.")

    return ascii_domain
