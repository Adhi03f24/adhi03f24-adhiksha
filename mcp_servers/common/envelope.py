"""Standard ToolEnvelope schema, deterministic hashing, secret scrubbing, and demo dataset loader."""

from __future__ import annotations

import copy
import hashlib
import json
import time
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from adhiksha.schemas.enums import ProviderMode
from adhiksha.security.secret_redactor import redact_dict, redact_secrets

DEFAULT_DEMO_DATASET_PATH = (
    Path(__file__).resolve().parents[2]
    / "demo_fixtures"
    / "mock_intel"
    / "syndicate_demo_dataset.json"
)


class ToolEnvelope(BaseModel):
    """Canonical MCP tool response wrapper aligned with plan.md Section 7."""

    tool_call_id: str
    tool_name: str
    provider_mode: ProviderMode
    tainted: bool
    duration_ms: int = Field(ge=0)
    raw_output_sha256: str = Field(min_length=64, max_length=64)
    data: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None
    error_code: str | None = None


def new_tool_call_id() -> str:
    """Return a unique opaque tool call correlation identifier."""
    return f"tc_{uuid.uuid4().hex[:16]}"


def canonical_output_sha256(data: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a JSON-serializable data mapping."""
    serialized = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def build_envelope(
    *,
    tool_name: str,
    data: dict[str, Any],
    provider_mode: ProviderMode,
    tainted: bool,
    started_at: float,
    warnings: list[str] | None = None,
    error: str | None = None,
    error_code: str | None = None,
    tool_call_id: str | None = None,
    redact: bool = True,
) -> ToolEnvelope:
    """Construct a ToolEnvelope after scrubbing secrets from data, warnings, and error."""
    duration_ms = max(0, int((time.monotonic() - started_at) * 1000))
    if redact:
        clean_data = redact_dict(data)
        clean_warnings = [redact_secrets(str(w))[0] for w in (warnings or [])]
        clean_error = redact_secrets(error)[0] if error is not None else None
    else:
        clean_data = data
        clean_warnings = [str(w) for w in (warnings or [])]
        clean_error = error

    return ToolEnvelope(
        tool_call_id=tool_call_id or new_tool_call_id(),
        tool_name=tool_name,
        provider_mode=provider_mode,
        tainted=tainted,
        duration_ms=duration_ms,
        raw_output_sha256=canonical_output_sha256(clean_data),
        data=clean_data,
        warnings=clean_warnings,
        error=clean_error,
        error_code=error_code,
    )


def error_envelope(
    *,
    tool_name: str,
    error_code: str,
    message: str,
    provider_mode: ProviderMode,
    started_at: float,
    tainted: bool = False,
    data: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
    tool_call_id: str | None = None,
) -> ToolEnvelope:
    """Build a structured, secret-scrubbed error ToolEnvelope."""
    return build_envelope(
        tool_name=tool_name,
        data=data or {},
        provider_mode=provider_mode,
        tainted=tainted,
        started_at=started_at,
        warnings=warnings,
        error=message,
        error_code=error_code,
        tool_call_id=tool_call_id,
    )


@lru_cache(maxsize=4)
def _load_demo_dataset_cached(resolved_path: str) -> dict[str, Any]:
    path = Path(resolved_path)
    raw = path.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in demo dataset: {path}")
    return parsed


def load_demo_dataset(dataset_path: Path | None = None) -> dict[str, Any]:
    """Load the synthetic Safe Demo intelligence dataset (cached, returns a defensive copy)."""
    target = (dataset_path or DEFAULT_DEMO_DATASET_PATH).resolve()
    return copy.deepcopy(_load_demo_dataset_cached(str(target)))
