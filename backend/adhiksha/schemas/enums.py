"""Domain enumerations for PROJECT ADHIKSHA (aligned with plan.md Section 6)."""

from __future__ import annotations

from enum import StrEnum


class CrimeCategory(StrEnum):
    FAKE_GOVT_UTILITY_APK = "fake_govt_utility_apk"
    PHISHING_PORTAL = "phishing_portal"
    INVESTMENT_TASK_SCAM = "investment_task_scam"
    DIGITAL_ARREST_IMPERSONATION = "digital_arrest_impersonation"
    MULE_NETWORK = "mule_network"
    CRYPTO_EXTORTION = "crypto_extortion"
    UNKNOWN = "unknown"


class IOCType(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    PHONE = "phone"
    UPI_ID = "upi_id"
    UTR_NUMBER = "utr_number"  # 12-digit Indian IMPS/UPI Unique Transaction Reference
    BANK_ACCOUNT = "bank_account"
    CRYPTO_BTC = "crypto_btc"
    CRYPTO_ETH = "crypto_eth"
    CRYPTO_TRC20 = "crypto_trc20"
    EMAIL = "email"
    TELEGRAM_BOT_HASH = "telegram_bot_hash"
    TELEGRAM_CHAT_ID = "telegram_chat_id"
    FIREBASE_DB = "firebase_db"
    SSL_CERT_SHA256 = "ssl_cert_sha256"
    SIGNING_CERT_SHA256 = "signing_cert_sha256"
    FAVICON_MMH3 = "favicon_mmh3"
    YARA_KIT_HASH = "yara_kit_hash"
    DEV_BUILD_PATH = "dev_build_path"
    ANALYTICS_ID = "analytics_id"
    ALIAS = "alias"
    APK_SHA256 = "apk_sha256"


class ConfidenceLevel(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    UNVERIFIED = "unverified"


class CaseStatus(StrEnum):
    CREATED = "created"
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ExecutionMode(StrEnum):
    DEMO = "demo"
    LIVE = "live"


class ProviderMode(StrEnum):
    LIVE = "live"
    CACHE = "cache"
    MOCK = "mock"
    DEMO_FIXTURE = "demo_fixture"
    UNCONFIGURED = "unconfigured"


class NodeLabel(StrEnum):
    CASE = "Case"
    APK = "APK"
    SIGNING_CERT = "SigningCert"
    URL = "URL"
    DOMAIN = "Domain"
    IP = "IP"
    SSL_CERT = "SSLCert"
    FIREBASE_DB = "FirebaseDB"
    TELEGRAM_BOT = "TelegramBot"
    PHONE_NUMBER = "PhoneNumber"
    UPI_ID = "UPI_ID"
    BANK_ACCOUNT = "BankAccount"
    CRYPTO_WALLET = "CryptoWallet"
    ALIAS = "Alias"
    SYNDICATE_CLUSTER = "SyndicateCluster"


class EdgeLabel(StrEnum):
    CONTAINS_IOC = "CONTAINS_IOC"
    SIGNED_BY = "SIGNED_BY"
    COMMUNICATES_WITH = "COMMUNICATES_WITH"
    HOSTED_ON = "HOSTED_ON"
    SHARES_INFRA = "SHARES_INFRA"
    TRANSFERS_TO = "TRANSFERS_TO"
    LINKED_TO_CASE = "LINKED_TO_CASE"


class LedgerEventType(StrEnum):
    INTAKE = "INTAKE"
    OCR_EXTRACT = "OCR_EXTRACT"
    TOOL_CALL = "TOOL_CALL"
    SANITIZE = "SANITIZE"
    HITL_PAUSED = "HITL_PAUSED"
    HITL_DECISION = "HITL_DECISION"
    LLM_SYNTH = "LLM_SYNTH"
    GRAPH_UPSERT = "GRAPH_UPSERT"
    REPORT_GEN = "REPORT_GEN"
    NOTICE_APPROVAL = "NOTICE_APPROVAL"
    CASE_ARCHIVE = "CASE_ARCHIVE"
    ERROR = "ERROR"


class ActorType(StrEnum):
    SYSTEM = "system"
    AGENT = "agent"
    MCP_TOOL = "mcp_tool"
    OFFICER = "officer"
