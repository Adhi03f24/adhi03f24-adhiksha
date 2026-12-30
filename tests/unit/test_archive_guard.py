"""Unit tests for archive_guard.py (zip bombs, traversal, symlinks, bounded reads)."""

from __future__ import annotations

import stat
import zipfile
from pathlib import Path

import pytest

from adhiksha.security.archive_guard import (
    ArchiveSecurityError,
    inspect_zip_archive,
    safe_read_zip_member,
)

DEMO_APK = Path("demo_fixtures/generated/kseb_bill_kyc_demo.apk")


def test_demo_apk_passes_archive_guard() -> None:
    result = inspect_zip_archive(DEMO_APK)
    assert result.entry_count == 7
    assert result.compression_ratio < 5.0
    assert "AndroidManifest.xml" in result.entry_names
    with zipfile.ZipFile(DEMO_APK, "r") as zf:
        data = safe_read_zip_member(zf, "AndroidManifest.xml")
        assert data.startswith(b"<?xml")


def test_archive_guard_rejects_zip_bomb_ratio(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * 200_000)

    with pytest.raises(ArchiveSecurityError) as exc_info:
        inspect_zip_archive(bomb, max_compression_ratio=100.0)
    assert exc_info.value.error_code == "ARCHIVE_BOMB_RATIO"


def test_archive_guard_rejects_traversal_windows_drive_nul_and_symlink(tmp_path: Path) -> None:
    bad_names = [
        "../evil.txt",
        "/etc/passwd",
        "\\windows\\system32\\cmd.exe",
        "C:\\Users\\x\\a.txt",
    ]
    for idx, member_name in enumerate(bad_names):
        zp = tmp_path / f"trav_{idx}.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr(member_name, b"nope")
        with pytest.raises(ArchiveSecurityError) as exc_info:
            inspect_zip_archive(zp)
        assert exc_info.value.error_code == "ARCHIVE_PATH_TRAVERSAL"

    # Python's zipfile.writestr truncates at \x00, so patch raw ZIP bytes directly.
    nul_zip = tmp_path / "nul_entry.zip"
    with zipfile.ZipFile(nul_zip, "w") as zf:
        zf.writestr("assets/badXname.txt", b"nope")
    nul_zip.write_bytes(nul_zip.read_bytes().replace(b"badXname", b"bad\x00name"))
    with pytest.raises(ArchiveSecurityError) as exc_info:
        inspect_zip_archive(nul_zip)
    assert exc_info.value.error_code == "ARCHIVE_PATH_TRAVERSAL"
    with zipfile.ZipFile(nul_zip, "r") as zf, pytest.raises(ArchiveSecurityError) as exc_info:
        safe_read_zip_member(zf, "assets/bad\x00name.txt")
    assert exc_info.value.error_code == "ARCHIVE_PATH_TRAVERSAL"

    sym = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym, "w") as zf:
        info = zipfile.ZipInfo("link.so")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(ArchiveSecurityError) as exc_info:
        inspect_zip_archive(sym)
    assert exc_info.value.error_code == "ARCHIVE_SYMLINK_REJECTED"


def test_archive_guard_enforces_entry_count_size_and_bounded_read(tmp_path: Path) -> None:
    many = tmp_path / "many.zip"
    with zipfile.ZipFile(many, "w") as zf:
        for i in range(12):
            zf.writestr(f"f{i}.txt", b"ok")
    with pytest.raises(ArchiveSecurityError) as exc_info:
        inspect_zip_archive(many, max_entries=5)
    assert exc_info.value.error_code == "ARCHIVE_TOO_MANY_ENTRIES"

    big = tmp_path / "big.zip"
    with zipfile.ZipFile(big, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("payload.bin", b"A" * 2048)
    with pytest.raises(ArchiveSecurityError) as exc_info:
        inspect_zip_archive(big, max_entry_bytes=1024)
    assert exc_info.value.error_code == "ARCHIVE_ENTRY_TOO_LARGE"
    with zipfile.ZipFile(big, "r") as zf:
        with pytest.raises(ArchiveSecurityError) as exc_info:
            safe_read_zip_member(zf, "payload.bin", max_entry_bytes=512)
        assert exc_info.value.error_code == "ARCHIVE_ENTRY_TOO_LARGE"
