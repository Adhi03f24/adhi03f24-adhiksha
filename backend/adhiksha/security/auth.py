"""Per-officer JWT/OIDC authentication, RBAC matrix, scrypt password store, and single-use WS tickets."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Literal

import jwt
from jwt import PyJWKClient

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase

logger = logging.getLogger(__name__)

Role = Literal["viewer", "investigator", "supervisor_approver", "admin"]
VALID_ROLES: frozenset[str] = frozenset({"viewer", "investigator", "supervisor_approver", "admin"})

_ROLE_RANK: dict[str, int] = {
    "viewer": 1,
    "investigator": 2,
    "supervisor_approver": 3,
    "admin": 4,
}


class AccountDisabledError(Exception):
    """Raised when valid credentials belong to a disabled officer account."""


@dataclass(frozen=True)
class AuthenticatedOfficer:
    """Verified principal bound to request context and immutable forensic ledger actor_id."""

    officer_id: str
    username: str
    full_name: str
    badge_id: str
    unit_name: str
    role: Role
    auth_method: Literal["local_jwt", "oidc_jwt", "service_api_key", "unauthenticated_demo"]
    token_version: int = 0

    @property
    def ledger_actor_id(self) -> str:
        """Canonical non-repudiated actor string persisted in the immutable audit ledger."""
        if self.auth_method in {"local_jwt", "oidc_jwt"}:
            return f"{self.badge_id}:{self.officer_id}"
        return self.officer_id

    def has_role(self, allowed_roles: tuple[Role, ...]) -> bool:
        if self.role == "admin":
            return True
        if self.role in allowed_roles:
            return True
        min_required = min(_ROLE_RANK.get(r, 99) for r in allowed_roles)
        return _ROLE_RANK.get(self.role, 0) >= min_required

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "officer_id": self.officer_id,
            "username": self.username,
            "full_name": self.full_name,
            "badge_id": self.badge_id,
            "unit_name": self.unit_name,
            "role": self.role,
            "auth_method": self.auth_method,
            "ledger_actor_id": self.ledger_actor_id,
        }


def hash_password(password: str) -> str:
    """Hash a password with salted scrypt (OWASP-recommended memory-hard KDF)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of salted scrypt hash."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = base64.b64decode(parts[1])
        expected = base64.b64decode(parts[2])
    except (ValueError, TypeError):
        return False
    actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
    return hmac.compare_digest(actual, expected)


_DUMMY_SCRYPT_HASH = hash_password("adhiksha-timing-equalizer-placeholder")


class OfficerStore:
    """SQLite-backed local officer credential & RBAC store (never returns password hashes)."""

    def __init__(self, app_db: AppDatabase) -> None:
        self.app_db = app_db

    @staticmethod
    def _row_to_dict(r: Any) -> dict[str, Any]:
        keys = set(r.keys())
        is_active = bool(r["is_active"]) if "is_active" in keys else bool(r["active"])
        return {
            "officer_id": str(r["officer_id"]),
            "username": str(r["username"]),
            "full_name": str(r["full_name"]),
            "badge_id": str(r["badge_id"]),
            "unit_name": str(r["unit_name"]),
            "role": str(r["role"]),
            "is_active": is_active,
            "active": is_active,
            "created_at_utc": str(r["created_at_utc"]),
        }

    def create_officer(
        self,
        *,
        username: str,
        password: str,
        full_name: str,
        badge_id: str,
        unit_name: str,
        role: Role,
    ) -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'. Allowed: {sorted(VALID_ROLES)}")
        clean_user = username.strip().lower()
        if not clean_user or len(clean_user) < 3:
            raise ValueError("Username must be at least 3 characters.")
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        officer_id = f"off_{uuid.uuid4().hex[:12]}"
        now_utc = dt.datetime.now(dt.UTC).isoformat()
        pw_hash = hash_password(password)
        with self.app_db.session() as conn:
            conn.execute(
                """
                INSERT INTO officers (
                    officer_id, username, password_hash, full_name, badge_id,
                    unit_name, role, active, is_active, token_version, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?)
                """,
                (
                    officer_id,
                    clean_user,
                    pw_hash,
                    full_name.strip() or clean_user,
                    badge_id.strip() or f"BADGE-{officer_id[-4:].upper()}",
                    unit_name.strip() or "Cyber Crime Police Station",
                    role,
                    now_utc,
                ),
            )
        return {
            "officer_id": officer_id,
            "username": clean_user,
            "full_name": full_name.strip() or clean_user,
            "badge_id": badge_id.strip() or f"BADGE-{officer_id[-4:].upper()}",
            "unit_name": unit_name.strip() or "Cyber Crime Police Station",
            "role": role,
            "is_active": True,
            "active": True,
            "created_at_utc": now_utc,
        }

    def authenticate(self, username: str, password: str) -> AuthenticatedOfficer | None:
        clean_user = username.strip().lower()
        with self.app_db.session() as conn:
            row = conn.execute(
                "SELECT * FROM officers WHERE username = ?",
                (clean_user,),
            ).fetchone()
        if row is None:
            # Equalize scrypt work factor to prevent username enumeration via timing.
            verify_password(password, _DUMMY_SCRYPT_HASH)
            return None
        if not verify_password(password, str(row["password_hash"])):
            return None
        keys = set(row.keys())
        is_active = bool(row["is_active"]) if "is_active" in keys else bool(row["active"])
        if not is_active:
            raise AccountDisabledError(f"Officer account '{clean_user}' is disabled.")
        token_version = int(row["token_version"]) if "token_version" in keys else 0
        raw_role = str(row["role"])
        role: Role = raw_role if raw_role in VALID_ROLES else "viewer"  # type: ignore[assignment]
        return AuthenticatedOfficer(
            officer_id=str(row["officer_id"]),
            username=str(row["username"]),
            full_name=str(row["full_name"]),
            badge_id=str(row["badge_id"]),
            unit_name=str(row["unit_name"]),
            role=role,
            auth_method="local_jwt",
            token_version=token_version,
        )

    def get_auth_state(self, officer_id: str) -> tuple[bool, int] | None:
        """Return (is_active, token_version) for a local officer ID, or None if not found."""
        with self.app_db.session() as conn:
            row = conn.execute(
                "SELECT active, is_active, token_version FROM officers WHERE officer_id = ?",
                (officer_id,),
            ).fetchone()
        if row is None:
            return None
        is_active = bool(row["is_active"]) and bool(row["active"])
        return is_active, int(row["token_version"])

    def update_officer(
        self,
        *,
        username: str,
        is_active: bool | None = None,
        password: str | None = None,
    ) -> dict[str, Any] | None:
        """Toggle is_active and/or reset password (salted scrypt), incrementing token_version on revocation."""
        if is_active is None and password is None:
            raise ValueError("Provide is_active and/or password to update.")
        if password is not None and len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        clean_user = username.strip().lower()
        with self.app_db.session() as conn:
            row = conn.execute(
                "SELECT * FROM officers WHERE username = ?",
                (clean_user,),
            ).fetchone()
            if row is None:
                return None
            sets: list[str] = []
            params: list[Any] = []
            bump_version = False
            if is_active is not None:
                flag = 1 if is_active else 0
                sets.extend(["is_active = ?", "active = ?"])
                params.extend([flag, flag])
                if not is_active:
                    bump_version = True
            if password is not None:
                sets.append("password_hash = ?")
                params.append(hash_password(password))
                bump_version = True
            if bump_version:
                sets.append("token_version = token_version + 1")
            params.append(clean_user)
            conn.execute(
                f"UPDATE officers SET {', '.join(sets)} WHERE username = ?",  # noqa: S608
                tuple(params),
            )
            updated = conn.execute(
                """
                SELECT officer_id, username, full_name, badge_id, unit_name, role, active, is_active, created_at_utc
                FROM officers WHERE username = ?
                """,
                (clean_user,),
            ).fetchone()
        return self._row_to_dict(updated) if updated is not None else None

    def list_officers(self) -> list[dict[str, Any]]:
        with self.app_db.session() as conn:
            rows = conn.execute(
                """
                SELECT officer_id, username, full_name, badge_id, unit_name, role, active, is_active, created_at_utc
                FROM officers ORDER BY created_at_utc ASC
                """
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def ensure_bootstrap_admin(self, settings: Settings) -> bool:
        """Create initial admin account ONLY when explicitly configured via env (no hardcoded creds)."""
        user = settings.local_officer_bootstrap_user.strip().lower()
        pw = settings.local_officer_bootstrap_password.get_secret_value()
        if not user or not pw:
            return False
        with self.app_db.session() as conn:
            exists = conn.execute("SELECT 1 FROM officers WHERE username = ?", (user,)).fetchone()
        if exists is not None:
            return False
        self.create_officer(
            username=user,
            password=pw,
            full_name=settings.local_officer_bootstrap_name,
            badge_id=settings.local_officer_bootstrap_badge,
            unit_name=settings.officer_default_unit,
            role="admin",
        )
        logger.info("Bootstrapped initial local admin officer account '%s'", user)
        return True


class TokenManager:
    """Issues and verifies HS256 local JWTs and optional OIDC RS256/ES256 tokens via JWKS."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        raw_secret = settings.jwt_secret_key.get_secret_value().strip()
        if raw_secret:
            self._local_secret = raw_secret
        else:
            # Development/demo ephemeral key (production/required mode rejects empty keys in config.py).
            self._local_secret = secrets.token_urlsafe(48)
            logger.warning(
                "JWT_SECRET_KEY not set; generated ephemeral dev signing key (sessions reset on restart)."
            )
        self._jwks_client: PyJWKClient | None = (
            PyJWKClient(settings.oidc_jwks_url) if settings.oidc_jwks_url else None
        )

    def issue_access_token(self, officer: AuthenticatedOfficer) -> tuple[str, int]:
        now = int(time.time())
        ttl_seconds = self.settings.jwt_access_token_ttl_minutes * 60
        payload: dict[str, Any] = {
            "sub": officer.officer_id,
            "preferred_username": officer.username,
            "name": officer.full_name,
            "badge_id": officer.badge_id,
            "unit": officer.unit_name,
            "role": officer.role,
            "tv": officer.token_version,
            "iss": "adhiksha-local",
            "iat": now,
            "exp": now + ttl_seconds,
        }
        token = jwt.encode(payload, self._local_secret, algorithm="HS256")
        return token, ttl_seconds

    def verify_access_token(self, token: str) -> AuthenticatedOfficer:
        """Verify either local HS256 JWT or configured OIDC JWKS JWT."""
        if not token:
            raise ValueError("Empty bearer token")
        header = jwt.get_unverified_header(token)
        alg = str(header.get("alg", ""))

        if self._jwks_client is not None and alg in {"RS256", "RS384", "RS512", "ES256", "ES384"}:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            decode_kwargs: dict[str, Any] = {
                "algorithms": ["RS256", "RS384", "RS512", "ES256", "ES384"],
                "options": {"verify_aud": bool(self.settings.oidc_audience)},
            }
            if self.settings.oidc_issuer_url:
                decode_kwargs["issuer"] = self.settings.oidc_issuer_url
            if self.settings.oidc_audience:
                decode_kwargs["audience"] = self.settings.oidc_audience
            claims = jwt.decode(token, signing_key.key, **decode_kwargs)
            role = self._extract_oidc_role(claims)
            return AuthenticatedOfficer(
                officer_id=str(claims["sub"]),
                username=str(claims.get("preferred_username") or claims.get("email") or claims["sub"]),
                full_name=str(claims.get("name") or claims.get("preferred_username") or claims["sub"]),
                badge_id=str(claims.get("badge_id") or claims["sub"]),
                unit_name=str(claims.get("unit") or self.settings.officer_default_unit),
                role=role,
                auth_method="oidc_jwt",
            )

        claims = jwt.decode(
            token,
            self._local_secret,
            algorithms=["HS256"],
            issuer="adhiksha-local",
        )
        raw_role = str(claims.get("role", "viewer"))
        role_val: Role = raw_role if raw_role in VALID_ROLES else "viewer"  # type: ignore[assignment]
        return AuthenticatedOfficer(
            officer_id=str(claims["sub"]),
            username=str(claims.get("preferred_username", claims["sub"])),
            full_name=str(claims.get("name", claims["sub"])),
            badge_id=str(claims.get("badge_id", claims["sub"])),
            unit_name=str(claims.get("unit", self.settings.officer_default_unit)),
            role=role_val,
            auth_method="local_jwt",
            token_version=int(claims.get("tv", 0)),
        )

    def _extract_oidc_role(self, claims: dict[str, Any]) -> Role:
        claim_val = claims.get(self.settings.oidc_role_claim)
        candidates: list[str] = []
        if isinstance(claim_val, str):
            candidates = [claim_val]
        elif isinstance(claim_val, list):
            candidates = [str(item) for item in claim_val]
        elif isinstance(claims.get("role"), str):
            candidates = [str(claims["role"])]

        best_role: Role = "viewer"
        best_rank = 0
        for cand in candidates:
            norm = cand.strip().lower()
            if norm in VALID_ROLES and _ROLE_RANK[norm] > best_rank:
                best_role = norm  # type: ignore[assignment]
                best_rank = _ROLE_RANK[norm]
        return best_role


@dataclass(frozen=True)
class _TicketRecord:
    officer: AuthenticatedOfficer
    case_id: str
    expires_at: float


class WSTicketStore:
    """Short-lived, single-use opaque WebSocket ticket store (Redis -> SQLite WAL -> memory fallback)."""

    def __init__(
        self,
        ttl_seconds: int = 30,
        *,
        app_db: AppDatabase | None = None,
        redis_url: str = "",
        redis_client: Any | None = None,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self._app_db = app_db
        self._redis_client: Any | None = redis_client
        self._lock = threading.Lock()
        self._tickets: dict[str, _TicketRecord] = {}
        if self._redis_client is None and redis_url.strip():
            try:
                import redis  # type: ignore[import-not-found]

                self._redis_client = redis.from_url(redis_url.strip(), decode_responses=True)
            except Exception as exc:
                logger.warning(
                    "Redis unavailable for WSTicketStore (%s); falling back to SQLite/memory.",
                    exc,
                )

    @property
    def backend_name(self) -> str:
        if self._redis_client is not None:
            return "redis"
        if self._app_db is not None:
            return "sqlite"
        return "memory"

    @staticmethod
    def _hash_ticket(ticket: str) -> str:
        return hashlib.sha256(ticket.encode("utf-8")).hexdigest()

    @staticmethod
    def _serialize_officer(officer: AuthenticatedOfficer) -> str:
        return json.dumps(
            {
                "officer_id": officer.officer_id,
                "username": officer.username,
                "full_name": officer.full_name,
                "badge_id": officer.badge_id,
                "unit_name": officer.unit_name,
                "role": officer.role,
                "auth_method": officer.auth_method,
                "token_version": officer.token_version,
            },
            sort_keys=True,
        )

    @staticmethod
    def _deserialize_officer(raw: str) -> AuthenticatedOfficer:
        data = json.loads(raw)
        role_raw = str(data.get("role", "viewer"))
        role_val: Role = role_raw if role_raw in VALID_ROLES else "viewer"  # type: ignore[assignment]
        raw_method = str(data.get("auth_method", "local_jwt"))
        valid_methods = {"local_jwt", "oidc_jwt", "service_api_key", "unauthenticated_demo"}
        auth_method: Literal["local_jwt", "oidc_jwt", "service_api_key", "unauthenticated_demo"] = (
            raw_method if raw_method in valid_methods else "local_jwt"  # type: ignore[assignment]
        )
        return AuthenticatedOfficer(
            officer_id=str(data["officer_id"]),
            username=str(data["username"]),
            full_name=str(data["full_name"]),
            badge_id=str(data["badge_id"]),
            unit_name=str(data["unit_name"]),
            role=role_val,
            auth_method=auth_method,
            token_version=int(data.get("token_version", 0)),
        )

    def revoke_officer(self, officer_id: str) -> None:
        """Delete queued SQLite/memory WS tickets issued for a disabled or reset officer."""
        with self._lock:
            to_drop = [k for k, rec in self._tickets.items() if rec.officer.officer_id == officer_id]
            for k in to_drop:
                self._tickets.pop(k, None)
        if self._app_db is not None:
            with self._app_db.session() as conn:
                rows = conn.execute("SELECT ticket_hash, officer_json FROM ws_tickets").fetchall()
                stale = [
                    str(r["ticket_hash"])
                    for r in rows
                    if str(json.loads(str(r["officer_json"])).get("officer_id")) == officer_id
                ]
                for th in stale:
                    conn.execute("DELETE FROM ws_tickets WHERE ticket_hash = ?", (th,))

    def issue(self, officer: AuthenticatedOfficer, case_id: str) -> tuple[str, int]:
        ticket = secrets.token_urlsafe(32)
        t_hash = self._hash_ticket(ticket)
        payload_json = json.dumps(
            {"case_id": case_id, "officer_json": self._serialize_officer(officer)},
            sort_keys=True,
        )

        if self._redis_client is not None:
            self._redis_client.setex(f"adhiksha:wst:{t_hash}", self.ttl_seconds, payload_json)
            return ticket, self.ttl_seconds

        if self._app_db is not None:
            now_epoch = time.time()
            with self._app_db.session() as conn:
                conn.execute("DELETE FROM ws_tickets WHERE expires_at_epoch < ?", (now_epoch,))
                conn.execute(
                    "INSERT INTO ws_tickets (ticket_hash, case_id, officer_json, expires_at_epoch) "
                    "VALUES (?, ?, ?, ?)",
                    (t_hash, case_id, self._serialize_officer(officer), now_epoch + self.ttl_seconds),
                )
            return ticket, self.ttl_seconds

        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._tickets[t_hash] = _TicketRecord(
                officer=officer,
                case_id=case_id,
                expires_at=now + self.ttl_seconds,
            )
        return ticket, self.ttl_seconds

    def consume(self, ticket: str | None, case_id: str) -> AuthenticatedOfficer | None:
        if not ticket:
            return None
        t_hash = self._hash_ticket(ticket)

        if self._redis_client is not None:
            key = f"adhiksha:wst:{t_hash}"
            raw = (
                self._redis_client.getdel(key)
                if hasattr(self._redis_client, "getdel")
                else self._redis_fallback_pop(self._redis_client, key)
            )
            if not raw:
                return None
            rec = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else str(raw))
            if not hmac.compare_digest(str(rec.get("case_id", "")), case_id):
                return None
            return self._deserialize_officer(str(rec["officer_json"]))

        if self._app_db is not None:
            now_epoch = time.time()
            with self._app_db.session() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT case_id, officer_json, expires_at_epoch FROM ws_tickets WHERE ticket_hash = ?",
                        (t_hash,),
                    ).fetchone()
                    conn.execute("DELETE FROM ws_tickets WHERE ticket_hash = ?", (t_hash,))
                    conn.execute("DELETE FROM ws_tickets WHERE expires_at_epoch < ?", (now_epoch,))
                    conn.execute("COMMIT")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
            if row is None or float(row["expires_at_epoch"]) < now_epoch:
                return None
            if not hmac.compare_digest(str(row["case_id"]), case_id):
                return None
            return self._deserialize_officer(str(row["officer_json"]))

        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            record = self._tickets.pop(t_hash, None)
        if record is None or record.expires_at < now:
            return None
        if not hmac.compare_digest(record.case_id, case_id):
            return None
        return record.officer

    @staticmethod
    def _redis_fallback_pop(client: Any, key: str) -> Any:
        pipe = client.pipeline()
        pipe.get(key)
        pipe.delete(key)
        val, _ = pipe.execute()
        return val

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._tickets.items() if v.expires_at < now]
        for k in expired:
            self._tickets.pop(k, None)
