"""
SupplyShield - Configuration & Security Policies
Reads environment variables for production deployments.
Run with: SUPPLYSHIELD_ENV=production to enable hardened mode.
"""
import os
from typing import List
from pydantic import BaseModel


def _env_bool(key: str, default: bool) -> bool:
    val = os.environ.get(key, "").lower()
    if val in ("1", "true", "yes"):
        return True
    if val in ("0", "false", "no"):
        return False
    return default


class Settings(BaseModel):
    APP_NAME: str = "SupplyShield"
    APP_VERSION: str = "1.0.0"

    # Read from env — defaults to 'production' for safety
    ENVIRONMENT: str = os.environ.get("SUPPLYSHIELD_ENV", "production")
    DEBUG: bool = _env_bool("SUPPLYSHIELD_DEBUG", False)

    # Gateway API Config
    HOST: str = os.environ.get("SUPPLYSHIELD_HOST", "127.0.0.1")
    PORT: int = int(os.environ.get("SUPPLYSHIELD_PORT", "8000"))

    # CORS — read from env (comma-separated), fallback to local dev
    CORS_ORIGINS: List[str] = [
        o.strip()
        for o in os.environ.get(
            "SUPPLYSHIELD_CORS_ORIGINS",
            "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if o.strip()
    ]

    # Ephemeral Sandbox Execution Limits
    SANDBOX_TIMEOUT_SECONDS: float = float(
        os.environ.get("SUPPLYSHIELD_SANDBOX_TIMEOUT", "10.0")
    )
    MAX_MEMORY_MB: int = 128
    TEMP_DIR_PREFIX: str = "supplyshield_env_"
    DOCKER_IMAGE: str = os.environ.get("SUPPLYSHIELD_DOCKER_IMAGE", "python:3.12-slim")
    # Default is FALSE (fail-closed): refuses host execution unless explicitly permitted
    ALLOW_WEAK_SANDBOX: bool = _env_bool(
        "SUPPLYSHIELD_ALLOW_WEAK_MODE",
        _env_bool("SUPPLYSHIELD_ALLOW_WEAK_SANDBOX", False)
    )
    ENABLE_SLEEP_SKIPPING: bool = _env_bool("SUPPLYSHIELD_ENABLE_SLEEP_SKIPPING", True)
    MAX_CONCURRENT_SCANS: int = int(os.environ.get("SUPPLYSHIELD_MAX_CONCURRENT_SCANS", "4"))

    # File & Input Limits
    MAX_UPLOAD_SIZE_BYTES: int = 524288   # 512 KB for Python files
    MAX_JSON_UPLOAD_SIZE_BYTES: int = 65536  # 64 KB for npm manifests
    MAX_CODE_LENGTH_CHARS: int = int(os.environ.get("SUPPLYSHIELD_MAX_CODE_CHARS", "200000"))  # 200k chars max
    ALLOWED_EXTENSIONS: List[str] = [".py", ".json", ".js"]

    # API Security & Rate Limiting
    API_KEY: str = os.environ.get("SUPPLYSHIELD_API_KEY", "")
    RATE_LIMIT_PER_MINUTE: int = int(
        os.environ.get("SUPPLYSHIELD_RATE_LIMIT", "30")
    )
    TRUSTED_PROXY: bool = _env_bool("SUPPLYSHIELD_TRUSTED_PROXY", False)
    ALLOWED_HOSTS: List[str] = [
        h.strip() for h in os.environ.get(
            "SUPPLYSHIELD_ALLOWED_HOSTS",
            "localhost,127.0.0.1,testserver,0.0.0.0,*.localhost"
        ).split(",") if h.strip()
    ]
    ALLOWED_WS_ORIGINS: List[str] = [
        o.strip() for o in os.environ.get(
            "SUPPLYSHIELD_ALLOWED_WS_ORIGINS",
            "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000"
        ).split(",") if o.strip()
    ]
    REQUIRE_CSRF_HEADER: bool = _env_bool("SUPPLYSHIELD_REQUIRE_CSRF_HEADER", True)
    AUDIT_STORE_FULL_SOURCE: bool = _env_bool("SUPPLYSHIELD_AUDIT_STORE_FULL_SOURCE", False)

    # Dangerous Function Signatures (AST Visitor)
    DANGEROUS_FUNCTIONS: List[str] = [
        "eval", "exec", "compile", "__import__",
        "os.system", "os.popen", "os.spawn",
        "subprocess.Popen", "subprocess.run", "subprocess.call",
        "shutil.rmtree", "pty.spawn"
    ]

    # Sensitive Target Files (Filesystem Watchdog / Canary)
    SENSITIVE_TARGET_FILES: List[str] = [
        ".ssh/id_rsa", ".ssh/id_ed25519",
        ".env", ".aws/credentials",
        ".config/gcloud", "passwd", "shadow"
    ]

    # Risk Scoring Thresholds
    RISK_THRESHOLD_SAFE: int = 29
    RISK_THRESHOLD_SUSPICIOUS: int = 69
    RISK_THRESHOLD_CRITICAL: int = 70


settings = Settings()
