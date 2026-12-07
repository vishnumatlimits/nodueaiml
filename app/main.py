"""Application factory."""
from __future__ import annotations

import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException
from starlette.middleware.sessions import SessionMiddleware

from . import db
from .core.config import get_settings
from .core.logging import configure_logging, log
from .core.rate_limit import RateLimited
from .core.security import AuthRequired, RedirectTo
from .core.templating import render
from .routers import auth, faculty, hod, hod_manage, public

BASE_DIR = Path(__file__).resolve().parent

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    cfg = get_settings()
    configure_logging(cfg.log_level)
    db.init_db(cfg)
    try:
        db.init_indexes()
        threading.Thread(target=db.run_startup_maintenance, daemon=True).start()
        log.info("Connected to MongoDB database '%s'", cfg.mongo_db)
    except Exception:  # noqa: BLE001
        log.exception("MongoDB is not reachable; pages that need data will fail until it is")
    yield
    db.close_db()


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(title=cfg.app_name, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    app.add_middleware(SessionMiddleware, secret_key=cfg.session_secret, session_cookie="nodue_session",
                       max_age=cfg.session_max_age_hours * 3600, same_site="lax", https_only=cfg.is_production)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.path.startswith(("/hod", "/faculty", "/login", "/api", "/status")):
            response.headers.setdefault("Cache-Control", "no-store")
        elif request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        return response

    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    for r in (public.router, auth.router, faculty.router, hod.router, hod.api_router, hod_manage.router):
        app.include_router(r)

    # --- error handling ---------------------------------------------------------------------------------
    @app.exception_handler(AuthRequired)
    async def _auth_required(request: Request, exc: AuthRequired):
        if exc.wants_json:
            return JSONResponse({"ok": False, "error": "Please sign in again."}, status_code=401)
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(RedirectTo)
    async def _redirect(request: Request, exc: RedirectTo):
        return RedirectResponse(exc.url, status_code=303)

    @app.exception_handler(RateLimited)
    async def _rate_limited(request: Request, exc: RateLimited):
        return render(request, "auth/login.html", error=exc.message, status_code=429, crumbs=[("Home", "/"), ("Staff login", None)])

    def _wants_json(request: Request) -> bool:
        return (request.url.path.startswith("/api/") or "application/json" in request.headers.get("accept", "")
                or request.headers.get("x-requested-with") == "fetch")

    TITLES = {400: "Bad request", 401: "Sign in required", 403: "Access denied", 404: "Page not found",
              405: "Method not allowed", 429: "Too many requests"}

    @app.exception_handler(HTTPException)
    async def _http(request: Request, exc: HTTPException):
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": exc.detail}, status_code=exc.status_code)
        return render(request, "errors/error.html", status_code=exc.status_code, code=exc.status_code,
                      title=TITLES.get(exc.status_code, "Something went wrong"),
                      detail=exc.detail if exc.status_code != 404 else "The page you are looking for does not exist or has moved.")

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": "Invalid request."}, status_code=422)
        return render(request, "errors/error.html", status_code=422, code=422, title="Invalid request",
                      detail="Some of the submitted information was missing or invalid.")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("Unhandled error on %s %s", request.method, request.url.path)
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": "Internal server error."}, status_code=500)
        return render(request, "errors/error.html", status_code=500, code=500, title="Something went wrong",
                      detail="An unexpected error occurred. Please try again in a moment.")

    return app


app = create_app()
