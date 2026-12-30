"""Content-addressed SHA-256 Evidence Vault with read-only artifact preservation."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class StoredBlob:
    sha256: str
    md5: str
    sha1: str
    size_bytes: int
    vault_relpath: str
    absolute_path: Path


def compute_digests(data: bytes) -> tuple[str, str, str]:
    """Return (sha256, md5, sha1) hex digests for forensic evidence tracking."""
    return (
        hashlib.sha256(data).hexdigest(),
        hashlib.md5(data, usedforsecurity=False).hexdigest(),
        hashlib.sha1(data, usedforsecurity=False).hexdigest(),
    )


class EvidenceVault:
    """Stores artifacts immutably under vault/<aa>/<bb>/<sha256> with chmod 0440."""

    def __init__(self, vault_dir: Path) -> None:
        self.vault_dir = vault_dir.resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)

    def put_bytes(self, data: bytes) -> StoredBlob:
        sha256_hex, md5_hex, sha1_hex = compute_digests(data)
        relpath = Path(sha256_hex[:2]) / sha256_hex[2:4] / sha256_hex
        target = (self.vault_dir / relpath).resolve()
        if self.vault_dir not in target.parents:
            raise ValueError("Vault path traversal rejected")

        if target.exists():
            existing = target.read_bytes()
            if hashlib.sha256(existing).hexdigest() != sha256_hex:
                raise RuntimeError(f"Vault integrity failure detected for {sha256_hex}")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_suffix(".tmp")
            tmp_path.write_bytes(data)
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IRGRP)  # 0440 read-only
            tmp_path.replace(target)

        return StoredBlob(
            sha256=sha256_hex,
            md5=md5_hex,
            sha1=sha1_hex,
            size_bytes=len(data),
            vault_relpath=relpath.as_posix(),
            absolute_path=target,
        )

    def put_staged_file(self, source_path: Path) -> StoredBlob:
        """Hash and commit a bounded temporary upload file into the vault without loading it into RAM."""
        sha256_h = hashlib.sha256()
        md5_h = hashlib.md5(usedforsecurity=False)
        sha1_h = hashlib.sha1(usedforsecurity=False)
        size_bytes = 0
        with source_path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                size_bytes += len(chunk)
                sha256_h.update(chunk)
                md5_h.update(chunk)
                sha1_h.update(chunk)

        sha256_hex = sha256_h.hexdigest()
        md5_hex = md5_h.hexdigest()
        sha1_hex = sha1_h.hexdigest()
        relpath = Path(sha256_hex[:2]) / sha256_hex[2:4] / sha256_hex
        target = (self.vault_dir / relpath).resolve()
        if self.vault_dir not in target.parents:
            raise ValueError("Vault path traversal rejected")

        if target.exists():
            actual = hashlib.sha256()
            with target.open("rb") as efh:
                while True:
                    chunk = efh.read(1024 * 1024)
                    if not chunk:
                        break
                    actual.update(chunk)
            if actual.hexdigest() != sha256_hex:
                raise RuntimeError(f"Vault integrity failure detected for {sha256_hex}")
            source_path.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_suffix(".tmp")
            with source_path.open("rb") as src, tmp_path.open("wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IRGRP)  # 0440 read-only
            tmp_path.replace(target)
            source_path.unlink(missing_ok=True)

        return StoredBlob(
            sha256=sha256_hex,
            md5=md5_hex,
            sha1=sha1_hex,
            size_bytes=size_bytes,
            vault_relpath=relpath.as_posix(),
            absolute_path=target,
        )

    def put_file(self, source_path: Path) -> StoredBlob:
        return self.put_bytes(source_path.read_bytes())

    def resolve_safe(self, vault_relpath: str) -> Path:
        candidate = (self.vault_dir / vault_relpath).resolve()
        if self.vault_dir not in candidate.parents:
            raise ValueError("Path traversal outside Evidence Vault is forbidden")
        if not candidate.is_file():
            raise FileNotFoundError(f"Evidence blob not found: {vault_relpath}")
        return candidate

    def verify_blob(self, vault_relpath: str, expected_sha256: str) -> bool:
        path = self.resolve_safe(vault_relpath)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        return actual == expected_sha256.lower()
