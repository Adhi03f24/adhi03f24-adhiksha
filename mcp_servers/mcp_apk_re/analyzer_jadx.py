"""Bounded headless JADX decompiler wrapper with automatic fallback signaling."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from adhiksha.security.archive_guard import ArchiveSecurityError, inspect_zip_archive
from mcp_servers.mcp_apk_re.analyzer_androguard import (
    extract_printable_strings,
    has_valid_dalvik_dex_magic,
    scan_archive_for_strings,
)

_MAX_SOURCE_FILES = 2_000
_MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
_DEFAULT_JADX_TIMEOUT_S = 90


def is_jadx_available() -> str | None:
    """Return the resolved path to the jadx binary, or None when absent."""
    return shutil.which("jadx")


def apk_has_dalvik_dex(archive_path: Path) -> bool:
    """Return True if any classes*.dex entry starts with Dalvik magic b'dex\\n'."""
    inspection = inspect_zip_archive(archive_path)
    dex_entries = [
        name
        for name in inspection.entry_names
        if name.lower().startswith("classes") and name.lower().endswith(".dex")
    ]
    if not dex_entries:
        return False

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        for name in dex_entries:
            try:
                info = zf.getinfo(name)
                with zf.open(info, mode="r") as stream:
                    magic = stream.read(8)
            except (KeyError, OSError, zipfile.BadZipFile):
                continue
            if has_valid_dalvik_dex_magic(magic):
                return True
    return False


def _collect_jadx_source_strings(
    sources_dir: Path,
    *,
    max_strings: int,
) -> tuple[list[str], bool]:
    if not sources_dir.is_dir():
        return [], False

    strings: list[str] = []
    seen: set[str] = set()
    truncated = False
    files_read = 0

    for file_path in sorted(sources_dir.rglob("*")):
        if not file_path.is_file() or file_path.suffix.lower() not in {".java", ".kt", ".xml"}:
            continue
        files_read += 1
        if files_read > _MAX_SOURCE_FILES:
            truncated = True
            break
        try:
            with file_path.open("rb") as fh:
                content = fh.read(_MAX_SOURCE_FILE_BYTES)
        except OSError:
            continue

        remaining = max_strings - len(strings)
        if remaining <= 0:
            truncated = True
            break
        file_strings, file_truncated = extract_printable_strings(content, max_strings=remaining)
        for item in file_strings:
            if item not in seen:
                if len(strings) >= max_strings:
                    truncated = True
                    break
                seen.add(item)
                strings.append(item)
        if file_truncated:
            truncated = True
        if len(strings) >= max_strings:
            break

    return strings, truncated


def decompile_with_jadx(
    archive_path: Path,
    *,
    timeout_s: int = _DEFAULT_JADX_TIMEOUT_S,
    max_strings: int = 5000,
) -> tuple[bool, list[str], bool, list[str]]:
    """Run headless jadx into a temp directory when installed and DEX magic is valid.

    Returns ``(used_jadx, extracted_strings, truncated, warnings)``.
    """
    jadx_bin = is_jadx_available()
    if jadx_bin is None:
        return False, [], False, ["jadx binary not found on PATH; using androguard_fallback"]

    try:
        has_dex = apk_has_dalvik_dex(archive_path)
    except ArchiveSecurityError:
        raise
    if not has_dex:
        return (
            False,
            [],
            False,
            ["classes.dex lacks Dalvik magic b'dex\\n'; using androguard_fallback"],
        )

    warnings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="adhiksha_jadx_") as tmpdir:
        out_dir = Path(tmpdir)
        cmd = [
            jadx_bin,
            "--no-res",
            "--threads-count",
            "2",
            "-d",
            str(out_dir),
            str(archive_path),
        ]
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return (
                False,
                [],
                False,
                [f"jadx execution failed ({exc}); using androguard_fallback"],
            )

        if proc.returncode != 0:
            warnings.append(f"jadx_nonzero_exit:{proc.returncode}")

        source_strings, source_truncated = _collect_jadx_source_strings(
            out_dir / "sources",
            max_strings=max_strings,
        )

    if not source_strings:
        warnings.append("jadx produced no source strings; using androguard_fallback")
        return False, [], False, warnings

    remaining = max_strings - len(source_strings)
    asset_truncated = False
    if remaining > 0:
        asset_strings, asset_truncated, asset_warnings = scan_archive_for_strings(
            archive_path,
            max_strings=remaining,
            include_dex=False,
        )
        warnings.extend(asset_warnings)
        seen = set(source_strings)
        for item in asset_strings:
            if item not in seen and len(source_strings) < max_strings:
                seen.add(item)
                source_strings.append(item)

    return True, source_strings, (source_truncated or asset_truncated), warnings
