"""Safe YAML-backed adapter registry for mcp-govt-adapters.

Security controls:
- Parses YAML strictly with ``yaml.safe_load`` (never ``yaml.load``) and a size cap.
- Validates plugin module paths against an explicit namespace allowlist
  (default: ``mcp_servers.mcp_govt_adapters.live_stubs.``) before importing.
- Rejects unknown interfaces, invalid identifiers, and non-conforming classes
  with structured warnings rather than crashing server startup.
- Enforces the forensic-integrity rule in ``live`` mode: unconfigured adapters
  resolve to ``None`` so callers return ``ProviderMode.UNCONFIGURED`` with empty
  ``data={}`` (never synthetic/mock bank or CDR data).
- ``list_capabilities()`` reports env var NAMES only, never secret values.
"""

from __future__ import annotations

import importlib
import logging
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from adhiksha.schemas.enums import ExecutionMode, ProviderMode
from adhiksha.security.secret_redactor import redact_secrets
from mcp_servers.mcp_govt_adapters.interfaces import (
    ADAPTER_INTERFACES,
    ADAPTER_NAME_TO_INTERFACE,
    INTERFACE_LEGAL_AUTHORITY,
    AdapterCapability,
)
from mcp_servers.mcp_govt_adapters.live_stubs.shodan_censys_live import (
    ShodanCensysLiveAdapter,
)
from mcp_servers.mcp_govt_adapters.mock_providers import (
    MockBankUPIMuleAdapter,
    MockI4CRegistryAdapter,
    MockPassiveDNSAdapter,
    MockShodanCensysAdapter,
    MockTelecomCDRAdapter,
)

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "adapters.yaml"
DEFAULT_ALLOWED_MODULE_PREFIXES: tuple[str, ...] = (
    "mcp_servers.mcp_govt_adapters.live_stubs.",
)
MAX_CONFIG_BYTES = 262_144

_MODULE_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_CLASS_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_ENV_KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    "os.",
    "sys.",
    "builtins.",
    "subprocess.",
    "shutil.",
    "importlib.",
    "ctypes.",
    "pickle.",
    "marshal.",
    "eval.",
    "exec.",
)
_SHODAN_CENSYS_ENV_KEYS: tuple[str, ...] = (
    "SHODAN_API_KEY",
    "CENSYS_API_ID",
    "CENSYS_API_SECRET",
)


@dataclass
class _AdapterSlot:
    name: str
    interface_name: str
    mock_adapter: Any
    live_adapter: Any | None = None
    enabled: bool = False
    required_env_vars: tuple[str, ...] = ()
    declared_env_vars: tuple[str, ...] = ()
    requires_legal_authority: bool = False
    description: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _normalize_allowed_prefixes(prefixes: Sequence[str] | None) -> tuple[str, ...]:
    if prefixes is None:
        raw_env = os.getenv("GOVT_ADAPTERS_ALLOWED_MODULE_PREFIXES", "").strip()
        if not raw_env:
            return DEFAULT_ALLOWED_MODULE_PREFIXES
        candidates = [item.strip() for item in raw_env.split(",") if item.strip()]
    else:
        candidates = [str(item).strip() for item in prefixes if str(item).strip()]

    validated: list[str] = []
    for prefix in candidates:
        normalized = prefix if prefix.endswith(".") else f"{prefix}."
        if ".." in normalized or normalized.startswith("."):
            continue
        if any(normalized == bad or normalized.startswith(bad) for bad in _FORBIDDEN_MODULE_PREFIXES):
            continue
        if not re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+", normalized):
            continue
        validated.append(normalized)
    return tuple(validated) if validated else DEFAULT_ALLOWED_MODULE_PREFIXES


def validate_module_path(
    module_path: str,
    allowed_prefixes: Sequence[str] = DEFAULT_ALLOWED_MODULE_PREFIXES,
) -> tuple[bool, str | None]:
    """Validate that ``module_path`` is well-formed and inside an allowed namespace."""
    cleaned = module_path.strip()
    if not cleaned or not _MODULE_PATH_RE.fullmatch(cleaned) or ".." in cleaned:
        return False, f"Malformed module path '{cleaned}'"
    if any(cleaned.startswith(bad) for bad in _FORBIDDEN_MODULE_PREFIXES):
        return False, f"Forbidden standard-library execution module '{cleaned}'"
    if not any(cleaned.startswith(prefix) for prefix in allowed_prefixes):
        return (
            False,
            f"Module '{cleaned}' is outside allowed namespace prefixes {list(allowed_prefixes)}",
        )
    return True, None


def _present_env_keys(key_names: Sequence[str]) -> tuple[str, ...]:
    """Return configured environment variable NAMES only (never secret values)."""
    present: list[str] = []
    for key in key_names:
        if _ENV_KEY_NAME_RE.fullmatch(key) and os.getenv(key, "").strip():
            present.append(key)
    return tuple(dict.fromkeys(present))


def _sanitize_warning(text: str) -> str:
    cleaned, _ = redact_secrets(text)
    return cleaned


class AdapterRegistry:
    """Dynamic registry resolving mock vs. live adapters across all 5 govt families."""

    def __init__(
        self,
        *,
        config_path: Path | str | None = None,
        allowed_module_prefixes: Sequence[str] | None = None,
        dataset: dict[str, Any] | None = None,
        default_execution_mode: ExecutionMode | str | None = None,
    ) -> None:
        self._allowed_prefixes = _normalize_allowed_prefixes(allowed_module_prefixes)
        self.warnings: list[str] = []
        raw_mode = (
            default_execution_mode
            if default_execution_mode is not None
            else os.getenv("EXECUTION_MODE", ExecutionMode.DEMO.value)
        )
        try:
            self._default_mode = (
                raw_mode
                if isinstance(raw_mode, ExecutionMode)
                else ExecutionMode(str(raw_mode).strip().lower())
            )
        except ValueError:
            self.warnings.append(
                f"Invalid EXECUTION_MODE '{raw_mode}'; defaulting capability view to 'demo'."
            )
            self._default_mode = ExecutionMode.DEMO

        self._slots: dict[str, _AdapterSlot] = {
            "shodan_censys": _AdapterSlot(
                name="shodan_censys",
                interface_name="ShodanCensysAdapter",
                mock_adapter=MockShodanCensysAdapter(dataset=dataset),
                live_adapter=ShodanCensysLiveAdapter(),
                enabled=True,
                required_env_vars=(),
                declared_env_vars=_SHODAN_CENSYS_ENV_KEYS,
                requires_legal_authority=INTERFACE_LEGAL_AUTHORITY["shodan_censys"],
                description="Shodan / Censys host lookup and favicon MMH3 pivot",
            ),
            "passive_dns": _AdapterSlot(
                name="passive_dns",
                interface_name="PassiveDNSAdapter",
                mock_adapter=MockPassiveDNSAdapter(dataset=dataset),
                requires_legal_authority=INTERFACE_LEGAL_AUTHORITY["passive_dns"],
                description="Historical domain/IP passive DNS resolutions",
            ),
            "bank_upi_mule": _AdapterSlot(
                name="bank_upi_mule",
                interface_name="BankUPIMuleAdapter",
                mock_adapter=MockBankUPIMuleAdapter(dataset=dataset),
                requires_legal_authority=INTERFACE_LEGAL_AUTHORITY["bank_upi_mule"],
                description="Bank / NPCI UPI mule-trail trace (Sec 94 BNSS)",
            ),
            "telecom_cdr": _AdapterSlot(
                name="telecom_cdr",
                interface_name="TelecomCDRAdapter",
                mock_adapter=MockTelecomCDRAdapter(dataset=dataset),
                requires_legal_authority=INTERFACE_LEGAL_AUTHORITY["telecom_cdr"],
                description="TSP CDR / IPDR / tower dump query (Sec 94 BNSS)",
            ),
            "i4c_registry": _AdapterSlot(
                name="i4c_registry",
                interface_name="I4CRegistryAdapter",
                mock_adapter=MockI4CRegistryAdapter(dataset=dataset),
                requires_legal_authority=INTERFACE_LEGAL_AUTHORITY["i4c_registry"],
                description="MHA I4C / NCRP suspect registry correlation",
            ),
        }

        explicit_config = config_path is not None
        env_config = os.getenv("GOVT_ADAPTERS_CONFIG", "").strip()
        if explicit_config:
            target = Path(config_path)  # type: ignore[arg-type]
            self._load_yaml_file(target, warn_if_missing=True)
        elif env_config:
            target = Path(env_config)
            self._load_yaml_file(target, warn_if_missing=True)
        elif DEFAULT_CONFIG_PATH.exists():
            self._load_yaml_file(DEFAULT_CONFIG_PATH, warn_if_missing=False)

    @classmethod
    def from_env(cls) -> AdapterRegistry:
        """Build a registry from current environment variables and optional YAML config."""
        return cls()

    def _warn(self, message: str) -> None:
        clean = _sanitize_warning(message)
        logger.warning("%s", clean)
        self.warnings.append(clean)

    def _load_yaml_file(self, path: Path, *, warn_if_missing: bool) -> None:
        if not path.exists():
            if warn_if_missing:
                self._warn(f"Adapter config file not found: {path}")
            return
        if not path.is_file():
            self._warn(f"Adapter config path is not a regular file: {path}")
            return
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            self._warn(f"Unable to read adapter config '{path}': {exc}")
            return
        if len(raw_bytes) > MAX_CONFIG_BYTES:
            self._warn(
                f"Adapter config '{path}' exceeds max size ({len(raw_bytes)} > {MAX_CONFIG_BYTES} bytes)."
            )
            return
        try:
            parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            self._warn(f"Invalid YAML in adapter config '{path}': {type(exc).__name__}")
            return
        if parsed is None:
            return
        if not isinstance(parsed, dict):
            self._warn(f"Adapter config '{path}' must be a YAML mapping at top level.")
            return

        adapters_section = parsed.get("adapters")
        if adapters_section is None:
            return
        if not isinstance(adapters_section, dict):
            self._warn("YAML field 'adapters' must be a mapping keyed by adapter name.")
            return

        for adapter_name, entry in adapters_section.items():
            self._apply_yaml_entry(str(adapter_name), entry)

    def _apply_yaml_entry(self, adapter_name: str, entry: Any) -> None:
        slot = self._slots.get(adapter_name)
        if slot is None:
            self._warn(f"Rejected unknown adapter slot '{adapter_name}' in YAML config.")
            return
        if not isinstance(entry, dict):
            self._warn(f"Rejected adapter '{adapter_name}': config entry must be a mapping.")
            return

        interface_name = str(entry.get("interface", "")).strip()
        expected_interface = ADAPTER_NAME_TO_INTERFACE[adapter_name]
        if interface_name not in ADAPTER_INTERFACES:
            self._warn(
                f"Rejected adapter '{adapter_name}': unknown interface '{interface_name}'."
            )
            return
        if interface_name != expected_interface:
            self._warn(
                f"Rejected adapter '{adapter_name}': interface '{interface_name}' does not match expected '{expected_interface}'."
            )
            return

        enabled = bool(entry.get("enabled", False))
        raw_req = entry.get("required_env_vars", [])
        env_keys: list[str] = []
        if isinstance(raw_req, list):
            for item in raw_req:
                key_name = str(item).strip()
                if _ENV_KEY_NAME_RE.fullmatch(key_name):
                    env_keys.append(key_name)
                else:
                    self._warn(
                        f"Ignored invalid env var name in adapter '{adapter_name}' config."
                    )
        else:
            self._warn(
                f"Adapter '{adapter_name}' field 'required_env_vars' must be a list of key names."
            )

        slot.declared_env_vars = tuple(dict.fromkeys([*slot.declared_env_vars, *env_keys]))
        slot.required_env_vars = tuple(dict.fromkeys(env_keys))
        if "requires_legal_authority" in entry:
            slot.requires_legal_authority = bool(entry["requires_legal_authority"])
        if isinstance(entry.get("description"), str):
            slot.description = entry["description"].strip()[:240]

        if not enabled:
            slot.enabled = False
            slot.live_adapter = None
            return

        module_path = str(entry.get("module", "")).strip()
        class_name = str(entry.get("class", "")).strip()
        ok, reason = validate_module_path(module_path, self._allowed_prefixes)
        if not ok:
            self._warn(f"Rejected adapter '{adapter_name}': {reason}.")
            slot.enabled = False
            slot.live_adapter = None
            return
        if not _CLASS_NAME_RE.fullmatch(class_name):
            self._warn(
                f"Rejected adapter '{adapter_name}': invalid class name '{class_name}'."
            )
            slot.enabled = False
            slot.live_adapter = None
            return

        try:
            module = importlib.import_module(module_path)
            cls = getattr(module, class_name)
            instance = cls()
        except Exception as exc:
            self._warn(
                f"Failed to load adapter '{adapter_name}' ({module_path}.{class_name}): {type(exc).__name__}"
            )
            slot.enabled = False
            slot.live_adapter = None
            return

        expected_protocol = ADAPTER_INTERFACES[expected_interface]
        if not isinstance(instance, expected_protocol):
            self._warn(
                f"Rejected adapter '{adapter_name}': '{module_path}.{class_name}' does not implement {expected_interface}."
            )
            slot.enabled = False
            slot.live_adapter = None
            return

        slot.live_adapter = instance
        slot.enabled = True

    def _is_slot_live_ready(self, slot: _AdapterSlot) -> bool:
        if not slot.enabled or slot.live_adapter is None:
            return False
        if isinstance(slot.live_adapter, ShodanCensysLiveAdapter):
            return slot.live_adapter.is_configured()
        present = set(_present_env_keys(slot.required_env_vars))
        return all(req in present for req in slot.required_env_vars)

    def resolve(
        self,
        adapter_name: str,
        execution_mode: ExecutionMode | str = ExecutionMode.DEMO,
    ) -> Any | None:
        """Resolve an adapter instance for ``execution_mode``.

        In ``live`` mode, returns ``None`` whenever no live plugin or required
        credentials are configured — callers MUST return ``ProviderMode.UNCONFIGURED``.
        """
        slot = self._slots.get(adapter_name)
        if slot is None:
            return None
        mode = (
            execution_mode
            if isinstance(execution_mode, ExecutionMode)
            else ExecutionMode(str(execution_mode).strip().lower())
        )
        if mode == ExecutionMode.DEMO:
            return slot.mock_adapter
        if self._is_slot_live_ready(slot):
            return slot.live_adapter
        return None

    def list_capabilities(self) -> list[dict[str, Any]]:
        """Return capability summaries for all 5 adapter families (key NAMES only)."""
        capabilities: list[dict[str, Any]] = []
        for slot in self._slots.values():
            present = _present_env_keys(slot.declared_env_vars)
            if self._is_slot_live_ready(slot):
                mode = ProviderMode.LIVE
            elif self._default_mode == ExecutionMode.LIVE:
                mode = ProviderMode.UNCONFIGURED
            else:
                mode = ProviderMode.MOCK
            cap = AdapterCapability(
                name=slot.name,
                interface=slot.interface_name,
                provider_mode=mode,
                configured_keys_present=present,
                requires_legal_authority=slot.requires_legal_authority,
                description=slot.description,
            )
            capabilities.append(cap.to_dict())
        return capabilities
