"""ZIP/APK archive safety guard preventing zip-bombs, ZipSlip traversal, and symlinks."""

from __future__ import annotations

import os
import re
import stat
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path


def _configured_max_apk_mb() -> int:
    raw = os.getenv("APK_MAX_UPLOAD_MB", "").strip()
    try:
        val = int(raw) if raw else 100
        return max(100, min(val, 500))
    except ValueError:
        return 100


_MAX_APK_MB = _configured_max_apk_mb()
DEFAULT_MAX_ARCHIVE_BYTES = _MAX_APK_MB * 1024 * 1024  # synced with APK_MAX_UPLOAD_MB (default 100 MB)
DEFAULT_MAX_ENTRIES = 10_000
DEFAULT_MAX_ENTRY_BYTES = max(50, min(200, _MAX_APK_MB)) * 1024 * 1024  # 50–200 MB
DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES = max(250, _MAX_APK_MB * 3) * 1024 * 1024  # 250 MB–1.5 GB
DEFAULT_MAX_COMPRESSION_RATIO = 100.0

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class ArchiveSecurityError(ValueError):
    """Raised when a ZIP/APK archive violates extraction or inspection safety bounds."""

    def __init__(self, error_code: str, detail: str) -> None:
        self.error_code = error_code
        self.detail = detail
        super().__init__(f"{error_code}: {detail}")


@dataclass(frozen=True)
class ArchiveInspectionResult:
    size_bytes: int
    entry_count: int
    total_compressed_bytes: int
    total_uncompressed_bytes: int
    compression_ratio: float
    entry_names: list[str]
    warnings: list[str] = field(default_factory=list)


def _validate_member_name(name: str) -> None:
    if "\x00" in name:
        raise ArchiveSecurityError("ARCHIVE_PATH_TRAVERSAL", f"NUL byte in entry name: {name!r}")
    if name.startswith(("/", "\\")):
        raise ArchiveSecurityError("ARCHIVE_PATH_TRAVERSAL", f"Absolute path entry: {name!r}")
    if _WINDOWS_DRIVE_RE.match(name):
        raise ArchiveSecurityError("ARCHIVE_PATH_TRAVERSAL", f"Windows drive prefix in entry: {name!r}")
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    if any(part == ".." for part in parts):
        raise ArchiveSecurityError("ARCHIVE_PATH_TRAVERSAL", f"Path traversal segment in entry: {name!r}")


def _assert_no_raw_nul_in_central_directory(path: Path, start_dir: int, entry_count: int) -> None:
    """Detect NUL bytes in raw ZIP central-directory names before zipfile truncation hides them."""
    with path.open("rb") as fh:
        fh.seek(start_dir)
        for _ in range(entry_count):
            header = fh.read(46)
            if len(header) < 46 or header[:4] != b"PK\x01\x02":
                break
            fname_len, extra_len, comment_len = struct.unpack("<HHH", header[28:34])
            raw_name = fh.read(fname_len)
            if b"\x00" in raw_name:
                raise ArchiveSecurityError(
                    "ARCHIVE_PATH_TRAVERSAL",
                    f"NUL byte in raw ZIP central-directory entry name: {raw_name!r}",
                )
            fh.seek(extra_len + comment_len, 1)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def inspect_zip_archive(
    archive_path: Path,
    *,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
    max_total_uncompressed_bytes: int = DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> ArchiveInspectionResult:
    """Inspect ZIP/APK metadata before reading members, enforcing strict bomb/traversal limits."""
    path = Path(archive_path)
    if not path.is_file():
        raise ArchiveSecurityError("ARCHIVE_NOT_FOUND", f"Archive does not exist: {path}")

    size_bytes = path.stat().st_size
    if size_bytes > max_archive_bytes:
        raise ArchiveSecurityError(
            "ARCHIVE_TOO_LARGE",
            f"Archive size {size_bytes} exceeds limit {max_archive_bytes}",
        )

    try:
        zf = zipfile.ZipFile(path, mode="r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveSecurityError("ARCHIVE_INVALID_ZIP", f"Invalid ZIP archive: {exc}") from exc

    warnings: list[str] = []
    entry_names: list[str] = []
    seen_names: set[str] = set()
    total_compressed = 0
    total_uncompressed = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ArchiveSecurityError(
                "ARCHIVE_TOO_MANY_ENTRIES",
                f"Entry count {len(infos)} exceeds limit {max_entries}",
            )
        _assert_no_raw_nul_in_central_directory(path, zf.start_dir, len(infos))

        for info in infos:
            _validate_member_name(info.filename)
            if _is_symlink(info):
                raise ArchiveSecurityError(
                    "ARCHIVE_SYMLINK_REJECTED",
                    f"Symlink entry disallowed: {info.filename!r}",
                )
            if info.file_size < 0 or info.compress_size < 0:
                raise ArchiveSecurityError(
                    "ARCHIVE_INVALID_ZIP",
                    f"Negative entry size in header: {info.filename!r}",
                )
            if info.file_size > max_entry_bytes:
                raise ArchiveSecurityError(
                    "ARCHIVE_ENTRY_TOO_LARGE",
                    f"Entry {info.filename!r} uncompressed size {info.file_size} exceeds {max_entry_bytes}",
                )
            if info.file_size > 0 and info.compress_size == 0:
                raise ArchiveSecurityError(
                    "ARCHIVE_BOMB_RATIO",
                    f"Entry {info.filename!r} reports zero compressed size for {info.file_size} bytes",
                )
            if info.file_size > 0 and info.compress_size > 0:
                entry_ratio = info.file_size / info.compress_size
                if entry_ratio > max_compression_ratio:
                    raise ArchiveSecurityError(
                        "ARCHIVE_BOMB_RATIO",
                        f"Entry {info.filename!r} compression ratio {entry_ratio:.2f} exceeds {max_compression_ratio:.2f}",
                    )

            total_compressed += info.compress_size
            total_uncompressed += info.file_size
            if total_uncompressed > max_total_uncompressed_bytes:
                raise ArchiveSecurityError(
                    "ARCHIVE_TOTAL_TOO_LARGE",
                    f"Total uncompressed size {total_uncompressed} exceeds {max_total_uncompressed_bytes}",
                )

            if info.filename in seen_names:
                warnings.append(f"duplicate_entry:{info.filename}")
            else:
                seen_names.add(info.filename)
            entry_names.append(info.filename)

    if total_uncompressed > 0 and total_compressed == 0:
        raise ArchiveSecurityError("ARCHIVE_BOMB_RATIO", "Total compressed size is zero for non-empty archive")
    overall_ratio = (total_uncompressed / total_compressed) if total_compressed > 0 else 0.0
    if overall_ratio > max_compression_ratio:
        raise ArchiveSecurityError(
            "ARCHIVE_BOMB_RATIO",
            f"Overall compression ratio {overall_ratio:.2f} exceeds {max_compression_ratio:.2f}",
        )

    return ArchiveInspectionResult(
        size_bytes=size_bytes,
        entry_count=len(infos),
        total_compressed_bytes=total_compressed,
        total_uncompressed_bytes=total_uncompressed,
        compression_ratio=round(overall_ratio, 4),
        entry_names=entry_names,
        warnings=warnings,
    )


def safe_read_zip_member(
    zf: zipfile.ZipFile,
    member_name: str,
    *,
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
) -> bytes:
    """Read a ZIP member with bounded streaming to defeat spoofed central-directory sizes."""
    _validate_member_name(member_name)
    try:
        info = zf.getinfo(member_name)
    except KeyError as exc:
        raise ArchiveSecurityError("ARCHIVE_NOT_FOUND", f"Member not found: {member_name!r}") from exc

    if _is_symlink(info):
        raise ArchiveSecurityError("ARCHIVE_SYMLINK_REJECTED", f"Symlink entry disallowed: {member_name!r}")
    if info.file_size > max_entry_bytes:
        raise ArchiveSecurityError(
            "ARCHIVE_ENTRY_TOO_LARGE",
            f"Entry {member_name!r} header size {info.file_size} exceeds {max_entry_bytes}",
        )

    chunks: list[bytes] = []
    total_read = 0
    limit = max_entry_bytes + 1
    with zf.open(info, mode="r") as stream:
        while total_read < limit:
            chunk = stream.read(min(65_536, limit - total_read))
            if not chunk:
                break
            chunks.append(chunk)
            total_read += len(chunk)

    if total_read > max_entry_bytes:
        raise ArchiveSecurityError(
            "ARCHIVE_ENTRY_TOO_LARGE",
            f"Entry {member_name!r} actual decompressed bytes exceed {max_entry_bytes}",
        )
    return b"".join(chunks)
