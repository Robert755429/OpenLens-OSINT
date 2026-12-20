from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from app.config import get_settings
from app.core.demo_data import DEMO_DOMAINS
from app.core.errors import register_exception_handlers
from app.core.rate_limit import InMemoryRateLimiter
from app.routers import export, health, scan

BASE_DIR = Path(__file__).resolve().parent


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    limits = httpx.Limits(max_keepalive_connections=10, max_connections=20)
    async with httpx.AsyncClient(
        limits=limits,
        headers={"User-Agent": settings.user_agent},
    ) as client:
        app.state.http_client = client
        app.state.rate_limiter = InMemoryRateLimiter(
            max_requests=settings.rate_limit_requests,
            window_seconds=settings.rate_limit_window_seconds,
        )
        yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        debug=settings.app_env.lower() == "development",
        lifespan=lifespan,
    )

    # Abilita CORS per permettere al sito statico di keep-alive di chiamare /api/health
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "https://openlens-keepalive.onrender.com",
        ],
        allow_credentials=False,
        allow_methods=["GET"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

    app.include_router(health.router)
    app.include_router(scan.router)
    app.include_router(export.router)

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "app_name": settings.app_name,
                "demo_mode_default": settings.demo_mode,
                "demo_domains": DEMO_DOMAINS,
            },
        )

    return app


app = create_app()
