"""Pydantic BaseSettings configuration loading .env with security & mode validation."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LLMProvider = Literal[
    "ollama",
    "vllm",
    "gemini",
    "openai",
    "anthropic",
    "mock_deterministic",
]


class Settings(BaseSettings):
    """Central runtime configuration for ADHIKSHA (zero secret logging)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Runtime & Security ---
    adhiksha_env: Literal["development", "production"] = "development"
    execution_mode: Literal["demo", "live"] = "demo"
    auth_mode: Literal["optional", "required"] = "optional"
    adhiksha_api_key: SecretStr = SecretStr("")
    jwt_secret_key: SecretStr = SecretStr("")
    jwt_access_token_ttl_minutes: int = Field(default=480, ge=5, le=10080)
    oidc_issuer_url: str = ""
    oidc_jwks_url: str = ""
    oidc_audience: str = ""
    oidc_role_claim: str = "roles"
    local_officer_bootstrap_user: str = ""
    local_officer_bootstrap_password: SecretStr = SecretStr("")
    local_officer_bootstrap_badge: str = "IO-ADMIN-01"
    local_officer_bootstrap_name: str = "Administrator"
    legacy_ws_api_key_allowed: bool = False
    ws_ticket_ttl_seconds: int = Field(default=30, ge=5, le=300)
    cors_allowed_origins: str = "http://localhost:3000"
    officer_default_unit: str = "Cyber Crime Police Station"

    # --- Model-Agnostic LLM Router ---
    llm_provider: LLMProvider = "mock_deterministic"
    llm_model: str = "llama3.1:8b"
    llm_model_intake: str = ""
    llm_model_re_synth: str = ""
    llm_model_action: str = ""
    llm_temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    llm_timeout_seconds: int = Field(default=45, ge=5, le=300)

    # Local / air-gapped endpoints
    ollama_base_url: str = "http://host.docker.internal:11434"
    vllm_base_url: str = ""
    vllm_api_key: SecretStr = SecretStr("")

    # Cloud LLM API keys (optional; never logged)
    gemini_api_key: SecretStr = SecretStr("")
    openai_api_key: SecretStr = SecretStr("")
    anthropic_api_key: SecretStr = SecretStr("")

    # --- Knowledge Graph Backend ---
    graph_backend: Literal["auto", "neo4j", "sqlite_networkx"] = "auto"
    neo4j_uri: str = "bolt://neo4j:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: SecretStr = SecretStr("")

    # --- Immutable Forensic Audit Ledger ---
    ledger_backend: Literal["sqlite", "postgres"] = "sqlite"
    ledger_postgres_dsn: SecretStr = SecretStr("")
    ledger_signing_key_path: str = ""
    ledger_signing_key_b64: SecretStr = SecretStr("")
    ledger_public_keyring_json: str = ""
    ledger_anchor_mirror_path: str = ""
    ledger_anchor_worm_url: str = ""
    ledger_anchor_worm_bearer_token: SecretStr = SecretStr("")
    storage_root: Path = Path("./storage")

    # --- WebSocket Fanout Backend (P2-1) ---
    ws_fanout_backend: Literal["memory", "redis"] = "memory"
    redis_url: str = ""

    # --- FastMCP Transport & True Container Isolation (P0-1) ---
    mcp_transport: Literal["in_process", "http"] = "in_process"
    allow_in_process_mcp_dev: bool = False
    mcp_apk_re_url: str = "http://mcp-apk-re:8101/mcp"
    mcp_web_re_url: str = "http://mcp-web-re:8102/mcp"
    mcp_osint_free_url: str = "http://mcp-osint-free:8103/mcp"
    mcp_govt_adapters_url: str = "http://mcp-govt-adapters:8104/mcp"
    mcp_shared_vault_mount: str = "/app/storage/vault"
    mcp_http_timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)

    # --- Zero-Trust Sandboxing & Pivot Guardrails ---
    sandbox_runtime: Literal["docker", "mcp_remote"] = "docker"
    apk_max_upload_mb: int = Field(default=100, ge=1, le=500)
    image_max_upload_mb: int = Field(default=15, ge=1, le=100)
    max_pivot_depth: int = Field(default=3, ge=1, le=6)
    max_osint_queries_per_case: int = Field(default=60, ge=1, le=500)
    max_agent_steps: int = Field(default=40, ge=5, le=200)
    egress_proxy_url: str = "http://egress-proxy:3128"
    demo_phish_server_url: str = "http://127.0.0.1:8090"

    # --- Screenshot OCR / Vision Intake ---
    ocr_backend: Literal["auto", "tesseract", "vision_llm", "disabled"] = "auto"

    # --- Human-in-the-Loop (HITL) Compliance Gates ---
    hitl_enabled: bool = True
    hitl_auto_approve_demo: bool = False
    hitl_require_per_hop: bool = True

    # --- Optional Free/Tier OSINT Keys ---
    enable_live_telegram_passive_check: bool = False
    vt_api_key: SecretStr = SecretStr("")
    abuseipdb_api_key: SecretStr = SecretStr("")
    urlscan_api_key: SecretStr = SecretStr("")
    github_token: SecretStr = SecretStr("")
    etherscan_api_key: SecretStr = SecretStr("")
    trongrid_api_key: SecretStr = SecretStr("")

    # --- Optional Enterprise / Govt Adapter Overrides ---
    shodan_api_key: SecretStr = SecretStr("")
    censys_api_id: SecretStr = SecretStr("")
    censys_api_secret: SecretStr = SecretStr("")
    ghidra_mcp_url: str = ""
    frida_mcp_url: str = ""
    govt_adapters_config: str = "mcp_servers/mcp_govt_adapters/adapters.yaml"

    @field_validator("cors_allowed_origins")
    @classmethod
    def _validate_origins(cls, value: str) -> str:
        origins = [item.strip() for item in value.split(",") if item.strip()]
        if not origins:
            raise ValueError("CORS_ALLOWED_ORIGINS must specify at least one origin")
        for origin in origins:
            if "*" in origin:
                raise ValueError("Wildcard CORS origins are disallowed in ADHIKSHA")
        return ",".join(origins)

    @model_validator(mode="after")
    def _validate_mode_invariants(self) -> Settings:
        if self.ledger_backend == "postgres" and not self.ledger_postgres_dsn.get_secret_value():
            raise ValueError("LEDGER_POSTGRES_DSN is required when LEDGER_BACKEND=postgres")
        if self.graph_backend == "neo4j" and not self.neo4j_password.get_secret_value():
            raise ValueError("NEO4J_PASSWORD is required when GRAPH_BACKEND=neo4j")
        if self.execution_mode == "live" and self.hitl_auto_approve_demo:
            raise ValueError("HITL_AUTO_APPROVE_DEMO must be false when EXECUTION_MODE=live")
        if self.llm_provider == "vllm" and not self.vllm_base_url:
            raise ValueError("VLLM_BASE_URL is required when LLM_PROVIDER=vllm")
        if (
            self.execution_mode == "live"
            and self.mcp_transport == "in_process"
            and not self.allow_in_process_mcp_dev
        ):
            raise ValueError(
                "MCP_TRANSPORT=http is required when EXECUTION_MODE=live "
                "(set ALLOW_IN_PROCESS_MCP_DEV=true only for isolated local development)."
            )
        if self.adhiksha_env == "production" and self.legacy_ws_api_key_allowed:
            raise ValueError(
                "LEGACY_WS_API_KEY_ALLOWED must be false when ADHIKSHA_ENV=production."
            )
        if (
            self.effective_auth_mode == "required"
            and not self.oidc_jwks_url
            and len(self.jwt_secret_key.get_secret_value().strip()) < 32
        ):
            raise ValueError(
                "JWT_SECRET_KEY (>= 32 chars) or OIDC_JWKS_URL is required when AUTH_MODE=required."
            )
        return self

    @property
    def effective_auth_mode(self) -> Literal["optional", "required"]:
        """Force required auth in live or production deployments."""
        if self.execution_mode == "live" or self.adhiksha_env == "production":
            return "required"
        return self.auth_mode

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    @property
    def vault_dir(self) -> Path:
        return self.storage_root / "vault"

    @property
    def app_db_path(self) -> Path:
        return self.storage_root / "adhiksha.db"

    @property
    def ledger_db_path(self) -> Path:
        return self.storage_root / "ledger.db"

    @property
    def checkpoints_db_path(self) -> Path:
        return self.storage_root / "checkpoints.db"

    @property
    def auth_enabled(self) -> bool:
        return self.effective_auth_mode == "required" or bool(
            self.adhiksha_api_key.get_secret_value().strip()
        )

    def ensure_storage_dirs(self) -> None:
        self.storage_root.mkdir(parents=True, exist_ok=True)
        self.vault_dir.mkdir(parents=True, exist_ok=True)

    def model_for_agent(self, role: Literal["intake", "re_synth", "action", "default"]) -> str:
        """Resolve per-agent model override falling back to LLM_MODEL."""
        overrides = {
            "intake": self.llm_model_intake,
            "re_synth": self.llm_model_re_synth,
            "action": self.llm_model_action,
        }
        chosen = overrides.get(role, "").strip()
        return chosen or self.llm_model

    def public_runtime_summary(self) -> dict[str, object]:
        """Return strictly non-secret configuration suitable for /api/v1/config/runtime."""
        return {
            "adhiksha_env": self.adhiksha_env,
            "execution_mode": self.execution_mode,
            "auth_mode": self.effective_auth_mode,
            "auth_enabled": self.auth_enabled,
            "oidc_enabled": bool(self.oidc_issuer_url and self.oidc_jwks_url),
            "mcp_transport": self.mcp_transport,
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "graph_backend": self.graph_backend,
            "ledger_backend": self.ledger_backend,
            "ledger_anchor_configured": bool(
                self.ledger_signing_key_path.strip()
                or self.ledger_signing_key_b64.get_secret_value().strip()
            ),
            "ledger_anchor_worm_configured": bool(self.ledger_anchor_worm_url.strip()),
            "ws_fanout_backend": self.ws_fanout_backend,
            "sandbox_runtime": self.sandbox_runtime,
            "ocr_backend": self.ocr_backend,
            "hitl_enabled": self.hitl_enabled,
            "hitl_auto_approve_demo": self.hitl_auto_approve_demo,
            "hitl_require_per_hop": self.hitl_require_per_hop,
            "frida_mcp_configured": bool(self.frida_mcp_url.strip()),
            "apk_max_upload_mb": self.apk_max_upload_mb,
            "image_max_upload_mb": self.image_max_upload_mb,
            "max_pivot_depth": self.max_pivot_depth,
            "max_osint_queries_per_case": self.max_osint_queries_per_case,
            "max_agent_steps": self.max_agent_steps,
            "officer_default_unit": self.officer_default_unit,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached process-level Settings instance."""
    return Settings()
