"""Security, sanitization, OCR, SSRF, archive, and IOC validation utilities."""

from adhiksha.security.archive_guard import (
    ArchiveInspectionResult,
    ArchiveSecurityError,
    inspect_zip_archive,
    safe_read_zip_member,
)
from adhiksha.security.firewall import (
    DEFAULT_MAX_BYTES,
    UNTRUSTED_TAG,
    sanitize_apk_strings,
    sanitize_untrusted_text,
)
from adhiksha.security.image_ocr import (
    DEMO_RECEIPT_SHA256,
    ImageOCRResult,
    VisionOCRCallable,
    extract_text_from_image,
)
from adhiksha.security.ioc_validator import (
    ValidatedIOC,
    compute_ioc_id,
    extract_iocs_from_text,
    to_ioc_record,
    validate_ioc,
)
from adhiksha.security.secret_redactor import (
    RedactionMatch,
    hash_secret,
    mask_telegram_token,
    mask_token,
    redact_dict,
    redact_secrets,
)
from adhiksha.security.ssrf_guard import (
    SSRFBlockedError,
    SSRFValidationResult,
    build_demo_allowlist,
    is_ip_blocked,
    validate_url_ssrf,
)

__all__ = [
    "ArchiveInspectionResult",
    "ArchiveSecurityError",
    "DEFAULT_MAX_BYTES",
    "DEMO_RECEIPT_SHA256",
    "ImageOCRResult",
    "RedactionMatch",
    "SSRFBlockedError",
    "SSRFValidationResult",
    "UNTRUSTED_TAG",
    "ValidatedIOC",
    "VisionOCRCallable",
    "build_demo_allowlist",
    "compute_ioc_id",
    "extract_iocs_from_text",
    "extract_text_from_image",
    "hash_secret",
    "inspect_zip_archive",
    "is_ip_blocked",
    "mask_telegram_token",
    "mask_token",
    "redact_dict",
    "redact_secrets",
    "safe_read_zip_member",
    "sanitize_apk_strings",
    "sanitize_untrusted_text",
    "to_ioc_record",
    "validate_ioc",
    "validate_url_ssrf",
]
