"""Unit tests for model-agnostic LLM router and safe structured invocation."""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from adhiksha.config import Settings
from adhiksha.llm.router import (
    DeterministicMockLLM,
    LLMRouterError,
    build_llm,
    describe_provider,
)
from adhiksha.llm.structured import UntrustedBoundaryViolation, invoke_structured_safe


class IntakeOut(BaseModel):
    crime_category: str
    confidence: str
    rationale: str


def test_mock_provider_routing_and_classification(tmp_settings: Settings) -> None:
    llm = build_llm(tmp_settings, role="intake")
    assert isinstance(llm, DeterministicMockLLM)
    spec = describe_provider(tmp_settings, role="intake")
    assert spec.is_local_airgap is True

    out = invoke_structured_safe(
        llm,
        system_prompt="classify",
        user_prompt="Suspicious electricity bill KYC APK with READ_SMS",
        schema_cls=IntakeOut,
        schema_name="intake_classification",
    )
    assert out.crime_category == "fake_govt_utility_apk"


def test_untrusted_delimiter_required_guard() -> None:
    llm = DeterministicMockLLM()
    with pytest.raises(UntrustedBoundaryViolation):
        invoke_structured_safe(
            llm,
            system_prompt="summarize",
            user_prompt="RAW UNWRAPPED MALWARE STRING",
            schema_cls=IntakeOut,
            schema_name="re_synthesis",
            require_untrusted_delimiter=True,
        )


def test_cloud_providers_fail_clearly_without_api_keys() -> None:
    for provider in ("gemini", "openai", "anthropic"):
        cfg = Settings(_env_file=None, llm_provider=provider)  # type: ignore[call-arg]
        with pytest.raises(LLMRouterError, match="API_KEY"):
            build_llm(cfg)


def test_per_agent_model_override_and_airgap_flags() -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        llm_provider="ollama",
        llm_model="llama3.1:8b",
        llm_model_action="qwen2.5:14b",
        ollama_base_url="http://127.0.0.1:11434",
    )
    spec_default = describe_provider(cfg, role="intake")
    spec_action = describe_provider(cfg, role="action")
    assert spec_default.model_name == "llama3.1:8b"
    assert spec_action.model_name == "qwen2.5:14b"
    assert spec_action.is_local_airgap is True
