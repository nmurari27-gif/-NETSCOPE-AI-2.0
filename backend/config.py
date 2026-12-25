import collections
import ipaddress
import math
import re
from pathlib import Path
from typing import List, Optional, Union
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent

ALLOWED_JWT_ALGORITHMS = {"HS256", "HS384", "HS512"}
WEAK_SECRET_MARKERS = (
    "dummy",
    "change-me",
    "changeme",
    "replace",
    "placeholder",
    "example",
    "your_",
    "your-",
    "default",
    "netscope-admin-init",
    "supersecret",
    "secret-key",
    "dev-secret",
    "test-secret",
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = collections.Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _validate_strong_secret(value: str, field_name: str) -> str:
    clean = value.strip() if value else ""
    if len(clean) < 32:
        raise ValueError(f"{field_name} must be at least 32 characters long")
    lower = clean.lower()
    for marker in WEAK_SECRET_MARKERS:
        if marker in lower:
            raise ValueError(
                f"{field_name} contains a placeholder or predictable substring ('{marker}'). "
                "Generate a random 64-char hex secret with `python -c \"import secrets; print(secrets.token_hex(32))\"`."
            )
    ent_per_char = _shannon_entropy(clean)
    total_ent = ent_per_char * len(clean)
    if ent_per_char < 3.2 or total_ent < 160.0:
        raise ValueError(
            f"{field_name} entropy is too low ({total_ent:.1f} bits). "
            "Use a cryptographically random value of at least 32 bytes."
        )
    return clean


class Settings(BaseSettings):
    # Deployment / Server Binding (default loopback-only for safety)
    APP_ENV: str = "development"
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    RELOAD: bool = False

    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./netscope.db"

    # JWT Authentication (Required: minimum 32 chars, high entropy, no defaults)
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    # AI Provider Selection (empty, "anthropic", or "gemini")
    AI_PROVIDER: str = ""

    # Legacy Phase 2B.2 installation switch. Cloud evidence transmission now requires
    # explicit per-preview user approval; this field is kept for config compatibility.
    CLOUD_EVIDENCE_TRANSMISSION_ENABLED: bool = False

    # Anthropic Claude API
    ANTHROPIC_API_KEY: str = ""
    ANTHROPIC_MODEL: str = "claude-sonnet-4-5"
    ANTHROPIC_TIMEOUT_SECONDS: float = 30.0

    # Google Gemini API (BYOK: user-supplied key in backend/.env only)
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-3.8-flash"
    GEMINI_TIMEOUT_SECONDS: float = Field(default=30.0, ge=1.0, le=120.0)
    GEMINI_MAX_OUTPUT_TOKENS: int = Field(default=1024, ge=64, le=8192)
    GEMINI_MAX_CONTEXT_CHARS: int = Field(default=12000, ge=500, le=200000)
    # Conservative installation-level free-tier limits (defaults: 4 RPM / 18 RPD).
    GEMINI_REQUESTS_PER_MINUTE: int = Field(default=4, ge=1, le=1000)
    GEMINI_REQUESTS_PER_DAY: int = Field(default=18, ge=1, le=100000)

    # Chatbot Context Bounds
    CHAT_HISTORY_MAX_MESSAGES: int = 40

    # Invite Code & Admin Bootstrapping (Required: high entropy, distinct from JWT_SECRET)
    ADMIN_SECRET_KEY: str
    INITIAL_ADMIN_INVITE_CODE: Optional[str] = None
    INVITE_CODE_LENGTH: int = 16

    # Rate Limiting (SlowAPI)
    LOGIN_RATE_LIMIT: str = "5/5minutes"
    SIGNUP_RATE_LIMIT: str = "5/10minutes"
    CHAT_RATE_LIMIT: str = "20/1minute"
    SCAN_RATE_LIMIT: str = "10/5minutes"
    CAPTURE_RATE_LIMIT: str = "15/5minutes"
    INVESTIGATION_RATE_LIMIT: str = "20/5minutes"

    # Network Scanner Limits & Authorized Scope Allowlist
    SCAN_TIMEOUT_SECONDS: float = 1.5
    SCAN_CONCURRENCY: int = 50
    MAX_CIDR_PREFIX: int = 24
    SCAN_ALLOWED_CIDRS: Union[List[str], str] = [
        "127.0.0.1/32",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]

    # Capture Upload & Packet Analysis Limits
    TSHARK_PATH: Optional[str] = None
    CAPTURE_MAX_FILE_SIZE_MB: int = 100
    CAPTURE_ANALYSIS_TIMEOUT_SECONDS: float = 30.0
    SAMPLE_CAPTURE_PATH: Optional[str] = None

    # Deterministic Investigation Engine Limits (Phase 2C.1)
    INVESTIGATION_MAX_PACKETS: int = Field(default=1000, ge=10, le=10000)
    INVESTIGATION_MAX_SCAN_RESULTS: int = Field(default=1000, ge=10, le=5000)
    INVESTIGATION_PACKAGE_MAX_PACKETS: int = Field(default=50, ge=0, le=500)
    INVESTIGATION_PACKAGE_MAX_SCAN_RESULTS: int = Field(default=50, ge=0, le=500)
    INVESTIGATION_PACKAGE_MAX_FINDINGS: int = Field(default=100, ge=1, le=500)
    INVESTIGATION_PACKAGE_MAX_CHARS: int = Field(default=60000, ge=2000, le=500000)

    # CORS Settings (Default is empty list to prevent credentialed reflection)
    CORS_ORIGINS: Union[List[str], str] = []

    # Browser session cookie settings
    COOKIE_NAME: str = "netscope_access_token"
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: str = "strict"
    COOKIE_DOMAIN: Optional[str] = None

    # Optional TLS settings for HTTPS deployments
    SSL_CERTFILE: Optional[str] = None
    SSL_KEYFILE: Optional[str] = None

    @field_validator("DATABASE_URL")
    @classmethod
    def assemble_database_url(cls, v: str) -> str:
        prefix = "sqlite+aiosqlite:///"
        if v.startswith(prefix):
            raw_path = v[len(prefix):]
            p = Path(raw_path)
            if not p.is_absolute():
                abs_db_path = (BASE_DIR / p).resolve()
                return f"{prefix}{abs_db_path.as_posix()}"
        return v

    @field_validator("APP_ENV")
    @classmethod
    def validate_app_env(cls, v: str) -> str:
        clean = (v or "development").strip().lower()
        if clean not in {"development", "staging", "production", "test"}:
            raise ValueError("APP_ENV must be one of: development, staging, production, test")
        return clean

    @field_validator("JWT_ALGORITHM")
    @classmethod
    def validate_jwt_algorithm(cls, v: str) -> str:
        clean = (v or "").strip().upper()
        if clean not in ALLOWED_JWT_ALGORITHMS:
            raise ValueError(f"JWT_ALGORITHM must be one of: {sorted(ALLOWED_JWT_ALGORITHMS)}")
        return clean

    @field_validator("ANTHROPIC_MODEL")
    @classmethod
    def validate_anthropic_model(cls, v: str) -> str:
        clean = (v or "").strip()
        return clean or "claude-sonnet-4-5"

    @field_validator("GEMINI_MODEL")
    @classmethod
    def validate_gemini_model(cls, v: str) -> str:
        clean = (v or "").strip()
        if not clean:
            return "gemini-3.8-flash"
        if not re.match(r"^gemini-[A-Za-z0-9._-]+$", clean):
            raise ValueError(
                "GEMINI_MODEL must be a Gemini model name such as gemini-3.8-flash "
                "or gemini-3.5-flash-lite"
            )
        return clean

    @field_validator("JWT_SECRET")
    @classmethod
    def validate_jwt_secret(cls, v: str) -> str:
        return _validate_strong_secret(v, "JWT_SECRET")

    @field_validator("ADMIN_SECRET_KEY")
    @classmethod
    def validate_admin_secret_key(cls, v: str) -> str:
        return _validate_strong_secret(v, "ADMIN_SECRET_KEY")

    @field_validator("INITIAL_ADMIN_INVITE_CODE")
    @classmethod
    def validate_initial_admin_invite_code(cls, v: Optional[str]) -> Optional[str]:
        if not v or not v.strip():
            return None
        clean = v.strip()
        if re.search(r"netscope-admin-init|change|dummy|example|default", clean, re.I):
            raise ValueError(
                "INITIAL_ADMIN_INVITE_CODE must not use a predictable placeholder value. "
                "Leave empty to auto-generate securely."
            )
        return clean

    @field_validator("SCAN_ALLOWED_CIDRS", mode="before")
    @classmethod
    def validate_scan_allowed_cidrs(cls, v: Union[str, List[str], None]) -> List[str]:
        if v is None or v == "":
            return []
        raw_items = [item.strip() for item in v.split(",") if item.strip()] if isinstance(v, str) else [str(item).strip() for item in v if str(item).strip()]
        normalized: List[str] = []
        for item in raw_items:
            net = ipaddress.ip_network(item, strict=False)
            normalized.append(str(net))
        return normalized

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str], None]) -> List[str]:
        if not v:
            return []
        if isinstance(v, str):
            if v.strip() == "*":
                return ["*"]
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return list(v)

    @field_validator("COOKIE_SAMESITE")
    @classmethod
    def validate_cookie_samesite(cls, v: str) -> str:
        clean = (v or "").strip().lower()
        if clean not in {"strict", "lax", "none"}:
            raise ValueError("COOKIE_SAMESITE must be one of: strict, lax, none")
        return clean

    @model_validator(mode="after")
    def validate_cross_field_constraints(self) -> "Settings":
        if self.JWT_SECRET == self.ADMIN_SECRET_KEY:
            raise ValueError("JWT_SECRET and ADMIN_SECRET_KEY must be distinct random values")
        if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
            raise ValueError("COOKIE_SECURE must be true when COOKIE_SAMESITE is 'none'")
        if self.SSL_CERTFILE or self.SSL_KEYFILE:
            if not (self.SSL_CERTFILE and self.SSL_KEYFILE):
                raise ValueError("SSL_CERTFILE and SSL_KEYFILE must both be set to enable HTTPS")
        if self.APP_ENV == "production":
            if self.RELOAD:
                raise ValueError("RELOAD must be false when APP_ENV=production")
            if "*" in self.CORS_ORIGINS:
                raise ValueError("Wildcard CORS_ORIGINS ('*') is not permitted when APP_ENV=production")
            if not self.COOKIE_SECURE:
                raise ValueError("COOKIE_SECURE must be true when APP_ENV=production")
        if self.AI_PROVIDER.strip().lower() not in {"", "anthropic", "gemini"}:
            raise ValueError("AI_PROVIDER must be empty, 'anthropic', or 'gemini'")
        return self

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
