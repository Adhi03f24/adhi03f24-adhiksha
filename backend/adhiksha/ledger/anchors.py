"""Ed25519 signed ledger checkpoint anchors detecting full SQLite file replacement (P2-5)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.ledger.base import ForensicLedger

logger = logging.getLogger(__name__)

WormMirrorStatus = Literal["replicated", "failed", "unconfigured"]
WORM_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class AnchorRecord:
    anchor_id: str
    seq_id: int
    head_hash: str
    key_id: str
    signature_b64: str
    anchored_at_utc: str
    actor_id: str
    worm_mirror: WormMirrorStatus = "unconfigured"

    def signed_payload_dict(self) -> dict[str, Any]:
        """Exact signed anchor JSON payload replicated to off-box WORM storage."""
        return {
            "anchor_id": self.anchor_id,
            "seq_id": self.seq_id,
            "head_hash": self.head_hash,
            "key_id": self.key_id,
            "signature_b64": self.signature_b64,
            "anchored_at_utc": self.anchored_at_utc,
            "actor_id": self.actor_id,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.signed_payload_dict()
        payload["worm_mirror"] = self.worm_mirror
        return payload


def _canonical_payload(seq_id: int, head_hash: str, anchored_at_utc: str) -> bytes:
    return f"{seq_id}|{head_hash}|{anchored_at_utc}".encode("ascii")


def _derive_key_id(pubkey: Ed25519PublicKey) -> str:
    raw = pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


class LedgerAnchorManager:
    """Signs & verifies Ed25519 ledger checkpoints with key_id rotation, JSONL mirror, and optional WORM HTTP replication."""

    def __init__(self, settings: Settings, app_db: AppDatabase, ledger: ForensicLedger) -> None:
        self.settings = settings
        self.app_db = app_db
        self.ledger = ledger
        self._private_key: Ed25519PrivateKey = self._load_or_generate_key()
        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self.key_id: str = _derive_key_id(self._public_key)
        self._keyring: dict[str, Ed25519PublicKey] = self._load_keyring()
        self._keyring[self.key_id] = self._public_key

    def _load_or_generate_key(self) -> Ed25519PrivateKey:
        raw_b64 = self.settings.ledger_signing_key_b64.get_secret_value().strip()
        if raw_b64:
            seed = base64.b64decode(raw_b64)
            return Ed25519PrivateKey.from_private_bytes(seed)

        key_path_str = self.settings.ledger_signing_key_path.strip()
        if key_path_str:
            key_path = Path(key_path_str)
            if key_path.is_file():
                loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
                if isinstance(loaded, Ed25519PrivateKey):
                    return loaded
                raise ValueError("LEDGER_SIGNING_KEY_PATH must contain an Ed25519 private key.")
            pk = Ed25519PrivateKey.generate()
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_bytes(
                pk.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
            key_path.chmod(0o600)
            return pk

        logger.warning(
            "LEDGER_SIGNING_KEY_PATH/B64 not set; generated ephemeral Ed25519 anchor signing key."
        )
        return Ed25519PrivateKey.generate()

    def _load_keyring(self) -> dict[str, Ed25519PublicKey]:
        ring: dict[str, Ed25519PublicKey] = {}
        raw_json = self.settings.ledger_public_keyring_json.strip()
        if not raw_json:
            return ring
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for kid, pub_b64 in parsed.items():
                    pub_bytes = base64.b64decode(str(pub_b64))
                    ring[str(kid)] = Ed25519PublicKey.from_public_bytes(pub_bytes)
        except Exception as exc:
            logger.warning("Failed to parse LEDGER_PUBLIC_KEYRING_JSON: %s", exc)
        return ring

    def public_key_b64(self) -> str:
        raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    def register_public_key(self, key_id: str, pub_b64: str) -> None:
        """Register a historical public key for signature verification across key rotations."""
        self._keyring[key_id] = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))

    def _replicate_to_worm(self, anchor: AnchorRecord) -> WormMirrorStatus:
        """POST signed anchor JSON to optional LEDGER_ANCHOR_WORM_URL with strict 5s timeout."""
        worm_url = self.settings.ledger_anchor_worm_url.strip()
        if not worm_url:
            return "unconfigured"
        if not worm_url.lower().startswith(("http://", "https://")):
            logger.warning(
                "LEDGER_ANCHOR_WORM_URL must use http:// or https:// scheme (anchor %s).",
                anchor.anchor_id,
            )
            return "failed"

        headers: dict[str, str] = {"Content-Type": "application/json"}
        token = self.settings.ledger_anchor_worm_bearer_token.get_secret_value().strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"

        try:
            resp = httpx.post(
                worm_url,
                json=anchor.signed_payload_dict(),
                headers=headers,
                timeout=WORM_TIMEOUT_SECONDS,
            )
            if 200 <= resp.status_code < 300:
                return "replicated"
            logger.warning(
                "WORM anchor replication returned HTTP %s for anchor %s.",
                resp.status_code,
                anchor.anchor_id,
            )
            return "failed"
        except (httpx.HTTPError, OSError, ValueError) as exc:
            logger.warning(
                "WORM anchor replication failed (%s) for anchor %s.",
                type(exc).__name__,
                anchor.anchor_id,
            )
            return "failed"

    def sign_current_head(self, *, actor_id: str = "system") -> AnchorRecord:
        """Sign current (seq_id, head_hash), persist anchor, mirror locally, and replicate to WORM if configured."""
        seq_id, head_hash = self.ledger.get_head()
        anchored_at = dt.datetime.now(dt.UTC).isoformat()
        sig_bytes = self._private_key.sign(_canonical_payload(seq_id, head_hash, anchored_at))
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
        anchor = AnchorRecord(
            anchor_id=f"anc_{uuid.uuid4().hex[:12]}",
            seq_id=seq_id,
            head_hash=head_hash,
            key_id=self.key_id,
            signature_b64=sig_b64,
            anchored_at_utc=anchored_at,
            actor_id=actor_id,
            worm_mirror="unconfigured",
        )
        mirror = self.settings.ledger_anchor_mirror_path.strip()
        if mirror:
            mp = Path(mirror)
            mp.parent.mkdir(parents=True, exist_ok=True)
            with mp.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(anchor.signed_payload_dict(), sort_keys=True) + "\n")

        # Replicate before the single immutable INSERT so trg_ledger_anchors_no_update stays intact.
        worm_status = self._replicate_to_worm(anchor)
        anchor = replace(anchor, worm_mirror=worm_status)

        with self.app_db.session() as conn:
            conn.execute(
                """
                INSERT INTO ledger_anchors (
                    anchor_id, seq_id, head_hash, key_id, signature_b64, anchored_at_utc, actor_id, worm_mirror
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    anchor.anchor_id,
                    anchor.seq_id,
                    anchor.head_hash,
                    anchor.key_id,
                    anchor.signature_b64,
                    anchor.anchored_at_utc,
                    anchor.actor_id,
                    anchor.worm_mirror,
                ),
            )
        return anchor

    def list_anchors(self, limit: int = 50) -> list[AnchorRecord]:
        with self.app_db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM ledger_anchors ORDER BY seq_id DESC, anchored_at_utc DESC LIMIT ?",
                (limit,),
            ).fetchall()
        records: list[AnchorRecord] = []
        for r in rows:
            keys = set(r.keys())
            raw_worm = str(r["worm_mirror"]) if "worm_mirror" in keys else "unconfigured"
            worm_val: WormMirrorStatus = (
                raw_worm if raw_worm in {"replicated", "failed", "unconfigured"} else "unconfigured"  # type: ignore[assignment]
            )
            records.append(
                AnchorRecord(
                    anchor_id=str(r["anchor_id"]),
                    seq_id=int(r["seq_id"]),
                    head_hash=str(r["head_hash"]),
                    key_id=str(r["key_id"]),
                    signature_b64=str(r["signature_b64"]),
                    anchored_at_utc=str(r["anchored_at_utc"]),
                    actor_id=str(r["actor_id"]),
                    worm_mirror=worm_val,
                )
            )
        return records

    def verify_latest_anchor(self) -> tuple[bool | None, str, AnchorRecord | None]:
        """Verify latest anchor signature AND confirm ledger contains matching seq_id/entry_hash."""
        anchors = self.list_anchors(limit=1)
        if not anchors:
            return None, "no_anchors_recorded", None
        latest = anchors[0]
        pubkey = self._keyring.get(latest.key_id)
        if pubkey is None:
            return False, f"unknown_signing_key_id:{latest.key_id}", latest
        try:
            pubkey.verify(
                base64.b64decode(latest.signature_b64),
                _canonical_payload(latest.seq_id, latest.head_hash, latest.anchored_at_utc),
            )
        except (InvalidSignature, ValueError):
            return False, "invalid_ed25519_anchor_signature", latest

        if latest.seq_id == 0:
            return True, "anchor_signature_valid_genesis", latest

        # Ensure the current ledger DB actually contains that anchored entry hash (catches file replacement!).
        cur_seq, _ = self.ledger.get_head()
        if cur_seq < latest.seq_id:
            return False, f"ledger_truncated_or_replaced:{cur_seq}<{latest.seq_id}", latest

        matched = self.ledger.get_entry_by_seq(latest.seq_id)
        if matched is None:
            return False, f"anchored_seq_missing:{latest.seq_id}", latest
        if matched.entry_hash != latest.head_hash:
            return False, f"ledger_replaced_hash_mismatch_at_seq:{latest.seq_id}", latest
        return True, "anchor_verified", latest
