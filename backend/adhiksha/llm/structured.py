"""Safe structured-output invocation wrapper enforcing prompt-injection separation."""

from __future__ import annotations

import json
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from adhiksha.llm.router import LLMRouterError, StructuredLLMProtocol

ModelT = TypeVar("ModelT", bound=BaseModel)


class UntrustedBoundaryViolation(ValueError):
    """Raised if caller attempts to send tainted raw text without <untrusted_artifact> tags."""


def invoke_structured_safe(
    llm: StructuredLLMProtocol,
    *,
    system_prompt: str,
    user_prompt: str,
    schema_cls: type[ModelT],
    schema_name: str,
    require_untrusted_delimiter: bool = False,
) -> ModelT:
    """Invoke a tool-free LLM and strictly validate its JSON output against a Pydantic model."""
    if require_untrusted_delimiter and (
        "<untrusted_artifact" not in user_prompt or "</untrusted_artifact>" not in user_prompt
    ):
        raise UntrustedBoundaryViolation(
            "Tainted artifact content must be wrapped in <untrusted_artifact> delimiters."
        )

    schema_hint = json.dumps(schema_cls.model_json_schema(), ensure_ascii=True)
    guided_prompt = (
        f"{system_prompt}\n"
        f"You MUST respond ONLY with a single JSON object conforming strictly to this JSON Schema:\n{schema_hint}"
    )
    raw_dict = llm.invoke_json(
        system_prompt=guided_prompt,
        user_prompt=user_prompt,
        schema_name=schema_name,
    )
    try:
        return schema_cls.model_validate(raw_dict)
    except ValidationError as exc:
        # One bounded retry with exact validation error feedback for real-world LLM variance.
        retry_prompt = (
            f"{guided_prompt}\n"
            f"Previous JSON failed validation ({exc.error_count()} errors). Fix and output ONLY valid JSON."
        )
        raw_retry = llm.invoke_json(
            system_prompt=retry_prompt,
            user_prompt=user_prompt,
            schema_name=schema_name,
        )
        try:
            return schema_cls.model_validate(raw_retry)
        except ValidationError as exc2:
            raise LLMRouterError(
                f"LLM output failed schema validation for {schema_cls.__name__}: {exc2.error_count()} errors ({exc2.errors()[:2]})"
            ) from exc2
