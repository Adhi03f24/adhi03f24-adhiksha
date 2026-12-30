"""Unit tests for secret and Telegram bot token redaction + SHA-256 correlation hashing."""

from __future__ import annotations

from adhiksha.security.secret_redactor import (
    hash_secret,
    mask_telegram_token,
    redact_dict,
    redact_secrets,
)


def test_telegram_token_masking_preserves_deterministic_hash() -> None:
    raw = "bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001"
    masked_a, hash_a = mask_telegram_token(raw)
    masked_b, hash_b = mask_telegram_token("990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001")

    assert hash_a == hash_b
    assert hash_a == hash_secret("990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001")
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in masked_a
    assert masked_a.startswith("bot9900***:")
    assert masked_a == masked_b


def test_redact_secrets_multiple_patterns() -> None:
    text = (
        "tg=bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001 "
        "bearer Bearer abcdefghijklmnopqrstuvwxyz1234 "
        "gh=ghp_1234567890abcdefghij1234567890"
    )
    redacted, matches = redact_secrets(text)
    assert len(matches) == 3
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in redacted
    assert "abcdefghijklmnopqrstuvwxyz1234" not in redacted
    assert "ghp_1234567890abcdefghij1234567890" not in redacted
    assert "[sha256:" in redacted


def test_redact_dict_recursive_key_scrubbing() -> None:
    payload = {
        "case_id": "DEMO-2026-001",
        "nested": {"gemini_api_key": "AIzaSyDummyKeyValueForTesting000000001"},
        "items": ["bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001"],
    }
    clean = redact_dict(payload)
    assert clean["case_id"] == "DEMO-2026-001"
    assert "AIzaSyDummyKeyValueForTesting000000001" not in clean["nested"]["gemini_api_key"]
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in clean["items"][0]


def test_redact_secrets_quoted_json_keys() -> None:
    raw_json = '{"api_key": "abcdefghijklmnop", "password": "SuperSecretValue12345"}'
    redacted, matches = redact_secrets(raw_json)
    assert len(matches) == 2
    assert "abcdefghijklmnop" not in redacted
    assert "SuperSecretValue12345" not in redacted
    assert "[sha256:" in redacted
