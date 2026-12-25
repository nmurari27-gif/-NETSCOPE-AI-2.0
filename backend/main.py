from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from auth import limiter, router as auth_router
from capture import router as capture_router, stop_all_live_captures
from chatbot import router as chatbot_router
from config import settings
from database import init_db
from investigations import router as investigations_router
from scanner import router as scanner_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: create database tables and seed initial admin invite code
    await init_db()
    try:
        yield
    finally:
        await stop_all_live_captures()


app = FastAPI(
    title="Netscope AI API",
    description="Cybersecurity & Network Intelligence Platform Backend",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Attach SlowAPI rate limiter state and exception handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Configure CORS Middleware
# Only allow credentials when CORS_ORIGINS is an explicit, non-wildcard origin list
allow_credentials = bool(settings.CORS_ORIGINS) and "*" not in settings.CORS_ORIGINS

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response

# Mount the core route groups
app.include_router(auth_router)
app.include_router(scanner_router)
app.include_router(chatbot_router)
app.include_router(capture_router)
app.include_router(investigations_router)


@app.get("/", tags=["health"])
async def health_check():
    return {
        "status": "online",
        "platform": "Netscope AI",
        "version": "2.0.0",
        "docs_url": "/docs",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn_kwargs = {
        "host": settings.HOST,
        "port": settings.PORT,
        "reload": settings.RELOAD,
    }
    if settings.SSL_CERTFILE and settings.SSL_KEYFILE:
        uvicorn_kwargs["ssl_certfile"] = settings.SSL_CERTFILE
        uvicorn_kwargs["ssl_keyfile"] = settings.SSL_KEYFILE

    uvicorn.run("main:app", **uvicorn_kwargs)

