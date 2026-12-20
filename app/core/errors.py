from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


class OpenLensError(Exception):
    def __init__(
        self,
        message: str,
        status_code: int = 400,
        code: str = "OPENLENS_ERROR",
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.detail = detail or message


class InvalidDomainError(OpenLensError):
    def __init__(self, message: str = "Dominio non valido. Inserisci un dominio pubblico come example.org.") -> None:
        super().__init__(message=message, status_code=400, code="INVALID_DOMAIN")


class BlockedTargetError(OpenLensError):
    def __init__(
        self,
        message: str = "Bersaglio bloccato dalla protezione anti-SSRF: sono consentiti solo domini pubblici.",
    ) -> None:
        super().__init__(message=message, status_code=400, code="BLOCKED_TARGET")


class RateLimitExceededError(OpenLensError):
    def __init__(self, retry_after: int = 60) -> None:
        super().__init__(
            message=f"Hai raggiunto il limite temporaneo di richieste. Riprova tra {retry_after} secondi.",
            status_code=429,
            code="RATE_LIMIT_EXCEEDED",
        )
        self.retry_after = retry_after


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(RateLimitExceededError)
    async def handle_rate_limit(_: Request, exc: RateLimitExceededError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.code, "message": exc.message, "detail": exc.detail},
            headers={"Retry-After": str(exc.retry_after)},
        )

    @app.exception_handler(OpenLensError)
    async def handle_openlens_error(_: Request, exc: OpenLensError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.code, "message": exc.message, "detail": exc.detail},
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "error": "INTERNAL_ERROR",
                "message": "Si è verificato un errore imprevisto durante l'elaborazione.",
                "detail": str(exc) if app.debug else "Errore interno del server.",
            },
        )
