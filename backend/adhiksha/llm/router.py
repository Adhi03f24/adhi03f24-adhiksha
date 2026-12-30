"""Model-agnostic LLM router supporting air-gapped local and cloud providers."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from adhiksha.config import LLMProvider, Settings

AgentRole = Literal["intake", "re_synth", "action", "default"]


class LLMRouterError(RuntimeError):
    """Raised when an LLM provider is misconfigured or missing required SDK/credentials."""


class StructuredLLMProtocol(Protocol):
    """Minimal tool-free structured-output contract used across ADHIKSHA agents."""

    provider: LLMProvider
    model_name: str
    supports_vision: bool

    def invoke_json(self, system_prompt: str, user_prompt: str, schema_name: str) -> dict[str, Any]:
        ...


@dataclass(frozen=True)
class ProviderSpec:
    provider: LLMProvider
    model_name: str
    endpoint: str | None
    supports_vision: bool
    is_local_airgap: bool


class DeterministicMockLLM:
    """Zero-network, deterministic fallback LLM for CI, unit tests, and Safe Demo Mode."""

    provider: LLMProvider = "mock_deterministic"
    supports_vision: bool = False

    def __init__(self, model_name: str = "deterministic-rule-engine-v1") -> None:
        self.model_name = model_name

    def invoke_json(self, system_prompt: str, user_prompt: str, schema_name: str) -> dict[str, Any]:
        lowered = user_prompt.lower()
        if schema_name == "intake_classification":
            if any(k in lowered for k in ("apk", "read_sms", "accessibility", "kseb", "electricity", "msedcl")):
                return {
                    "crime_category": "fake_govt_utility_apk",
                    "confidence": "high",
                    "rationale": "Matched utility/government KYC APK indicators.",
                    "provider_mode": "mock",
                }
            if any(k in lowered for k in ("challan", "phish", "vehicle_no", "otp", "http://", "https://")):
                return {
                    "crime_category": "phishing_portal",
                    "confidence": "high",
                    "rationale": "Matched credential/OTP harvesting web portal indicators.",
                    "provider_mode": "mock",
                }
            if any(k in lowered for k in ("task", "investment", "utr", "upi", "telegram", "part-time")):
                return {
                    "crime_category": "investment_task_scam",
                    "confidence": "high",
                    "rationale": "Matched task/investment scam payment indicators.",
                    "provider_mode": "mock",
                }
            return {
                "crime_category": "unknown",
                "confidence": "medium",
                "rationale": "No strong rule-based modus operandi signal matched in mock mode.",
                "provider_mode": "mock",
            }
        if schema_name == "re_synthesis":
            return {
                "summary": "Deterministic summary generated from validated static/dynamic RE outputs.",
                "key_indicators": [],
                "taint_acknowledged": "<untrusted_artifact" in user_prompt,
                "provider_mode": "mock",
            }
        if schema_name == "action_hypothesis":
            return {
                "statement": "Linked indicators suggest coordinated fraud infrastructure reuse across artifacts.",
                "opsec_mistake_summary": "Domestic payment handles, shared backend identifiers, or developer build paths expose attribution leads.",
                "supporting_tool_call_ids": [],
                "contradicting_or_gap_notes": ["Verify restricted KYC/CDR data strictly via Section 94 BNSS notice."],
                "provider_mode": "mock",
            }
        return {"status": "ok", "schema_name": schema_name, "provider_mode": "mock"}


class LangChainProviderAdapter:
    """Thin wrapper around a LangChain chat model enforcing zero tool binding."""

    def __init__(
        self,
        provider: LLMProvider,
        model_name: str,
        chat_model: Any,
        supports_vision: bool = False,
    ) -> None:
        self.provider = provider
        self.model_name = model_name
        self._chat_model = chat_model
        self.supports_vision = supports_vision

    def invoke_json(self, system_prompt: str, user_prompt: str, schema_name: str) -> dict[str, Any]:
        import json
        import re

        # Deliberately pass plain message dicts — never bind shell or network tools.
        messages = [
            ("system", f"{system_prompt}\nRespond strictly with valid JSON matching {schema_name}."),
            ("human", user_prompt),
        ]
        response = self._chat_model.invoke(messages)
        content = response.content if isinstance(response.content, str) else json.dumps(response.content)
        # Strip reasoning model <think>...</think> blocks before locating JSON.
        text = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL | re.IGNORECASE).strip()
        fence_match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, flags=re.DOTALL | re.IGNORECASE)
        if fence_match:
            text = fence_match.group(1).strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end > start:
                parsed = json.loads(text[start : end + 1])
            else:
                raise
        if not isinstance(parsed, dict):
            raise LLMRouterError(f"Expected JSON object from {self.provider}, got {type(parsed).__name__}")
        return parsed


def _require_module(module_name: str, extra_hint: str) -> Any:
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise LLMRouterError(
            f"Optional package '{module_name}' is not installed. Install with: uv pip install -e '.[{extra_hint}]'"
        ) from exc


def describe_provider(settings: Settings, role: AgentRole = "default") -> ProviderSpec:
    """Return non-secret metadata describing the active LLM provider for a role."""
    model = settings.model_for_agent(role)
    provider = settings.llm_provider
    if provider == "mock_deterministic":
        return ProviderSpec(provider, model or "deterministic-rule-engine-v1", None, False, True)
    if provider == "ollama":
        vision = any(tok in model.lower() for tok in ("vision", "llava", "gemma3", "qwen2.5-vl"))
        return ProviderSpec(provider, model, settings.ollama_base_url, vision, True)
    if provider == "vllm":
        return ProviderSpec(provider, model, settings.vllm_base_url or None, False, True)
    if provider == "gemini":
        return ProviderSpec(provider, model, "https://generativelanguage.googleapis.com", True, False)
    if provider == "openai":
        return ProviderSpec(provider, model, "https://api.openai.com", True, False)
    if provider == "anthropic":
        return ProviderSpec(provider, model, "https://api.anthropic.com", True, False)
    raise LLMRouterError(f"Unsupported LLM_PROVIDER: {provider}")


def build_llm(settings: Settings, role: AgentRole = "default") -> StructuredLLMProtocol:
    """Construct the configured tool-free LLM client for the specified agent role."""
    spec = describe_provider(settings, role)
    provider = spec.provider
    model = spec.model_name

    if provider == "mock_deterministic":
        return DeterministicMockLLM(model_name="deterministic-rule-engine-v1")

    if provider == "ollama":
        mod = _require_module("langchain_ollama", "llm")
        client = mod.ChatOllama(
            model=model,
            base_url=settings.ollama_base_url,
            temperature=settings.llm_temperature,
        )
        return LangChainProviderAdapter(provider, model, client, supports_vision=spec.supports_vision)

    if provider == "vllm":
        if not settings.vllm_base_url:
            raise LLMRouterError("VLLM_BASE_URL must be set when LLM_PROVIDER=vllm")
        mod = _require_module("langchain_openai", "llm")
        client = mod.ChatOpenAI(
            model=model,
            base_url=settings.vllm_base_url,
            api_key=settings.vllm_api_key.get_secret_value() or "vllm-local",
            temperature=settings.llm_temperature,
            timeout=settings.llm_timeout_seconds,
        )
        return LangChainProviderAdapter(provider, model, client, supports_vision=False)

    if provider == "gemini":
        api_key = settings.gemini_api_key.get_secret_value()
        if not api_key:
            raise LLMRouterError("GEMINI_API_KEY must be set when LLM_PROVIDER=gemini")
        mod = _require_module("langchain_google_genai", "llm")
        client = mod.ChatGoogleGenerativeAI(
            model=model,
            google_api_key=api_key,
            temperature=settings.llm_temperature,
            timeout=settings.llm_timeout_seconds,
        )
        return LangChainProviderAdapter(provider, model, client, supports_vision=True)

    if provider == "openai":
        api_key = settings.openai_api_key.get_secret_value()
        if not api_key:
            raise LLMRouterError("OPENAI_API_KEY must be set when LLM_PROVIDER=openai")
        mod = _require_module("langchain_openai", "llm")
        client = mod.ChatOpenAI(
            model=model,
            api_key=api_key,
            temperature=settings.llm_temperature,
            timeout=settings.llm_timeout_seconds,
        )
        return LangChainProviderAdapter(provider, model, client, supports_vision=True)

    if provider == "anthropic":
        api_key = settings.anthropic_api_key.get_secret_value()
        if not api_key:
            raise LLMRouterError("ANTHROPIC_API_KEY must be set when LLM_PROVIDER=anthropic")
        mod = _require_module("langchain_anthropic", "llm")
        client = mod.ChatAnthropic(
            model=model,
            api_key=api_key,
            temperature=settings.llm_temperature,
            timeout=settings.llm_timeout_seconds,
        )
        return LangChainProviderAdapter(provider, model, client, supports_vision=True)

    raise LLMRouterError(f"Unsupported LLM_PROVIDER: {provider}")
