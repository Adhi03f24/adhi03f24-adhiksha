"""Unit tests covering v1.1-2 through v1.1-8 audit fixes."""

from __future__ import annotations

import datetime as dt
import io
from pathlib import Path
from typing import Any

from reportlab.pdfgen import canvas

from adhiksha.agents.osint_agent import is_benign_or_local_url, select_pivotable_iocs
from adhiksha.db.database import AppDatabase
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.reports.templates.legal_notices import build_draft_notice
from adhiksha.schemas.action import RankedLead
from adhiksha.schemas.artifacts import IOCRecord
from adhiksha.schemas.enums import (
    ActorType,
    ConfidenceLevel,
    ExecutionMode,
    IOCType,
    LedgerEventType,
    ProviderMode,
)
from adhiksha.security.auth import AuthenticatedOfficer, WSTicketStore
from adhiksha.security.pdf_extractor import extract_text_from_pdf


class _FakeSyncRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    def setex(self, key: str, ttl: int, value: str) -> None:
        del ttl
        self.store[key] = value

    def getdel(self, key: str) -> str | None:
        return self.store.pop(key, None)


def _sample_officer() -> AuthenticatedOfficer:
    return AuthenticatedOfficer(
        officer_id="off_test_1",
        username="si_test",
        full_name="SI Test Officer",
        badge_id="KL-999",
        unit_name="Cyberdome",
        role="supervisor_approver",
        auth_method="local_jwt",
    )


def test_ws_ticket_store_sqlite_wal_multi_worker_single_use(tmp_path: Path) -> None:
    db = AppDatabase(tmp_path / "app.db")
    # Simulate two independent uvicorn worker instances sharing SQLite WAL.
    worker_a = WSTicketStore(ttl_seconds=30, app_db=db)
    worker_b = WSTicketStore(ttl_seconds=30, app_db=db)
    assert worker_a.backend_name == "sqlite"

    officer = _sample_officer()
    ticket, ttl = worker_a.issue(officer, "CASE-MW-1")
    assert ttl == 30

    # Cross-case consume must fail (and delete ticket to prevent probing).
    assert worker_b.consume(ticket, "CASE-OTHER") is None
    assert worker_b.consume(ticket, "CASE-MW-1") is None

    ticket2, _ = worker_a.issue(officer, "CASE-MW-2")
    got = worker_b.consume(ticket2, "CASE-MW-2")
    assert got is not None and got.officer_id == "off_test_1"
    # Replay must fail.
    assert worker_a.consume(ticket2, "CASE-MW-2") is None


def test_ws_ticket_store_redis_atomic_getdel() -> None:
    fake = _FakeSyncRedis()
    store = WSTicketStore(ttl_seconds=30, redis_client=fake)
    assert store.backend_name == "redis"

    ticket, _ = store.issue(_sample_officer(), "CASE-R-1")
    got = store.consume(ticket, "CASE-R-1")
    assert got is not None and got.badge_id == "KL-999"
    assert store.consume(ticket, "CASE-R-1") is None


def test_osint_filters_xml_namespaces_and_loopback_urls() -> None:
    assert is_benign_or_local_url("http://schemas.android.com/apk/res/android") is True
    assert is_benign_or_local_url("https://www.w3.org/1999/xhtml") is True
    assert is_benign_or_local_url("http://127.0.0.1:8090/kseb-kyc") is True
    assert is_benign_or_local_url("http://demo-phish:8090/echallan-pay") is True
    assert is_benign_or_local_url("http://192.168.1.10/admin") is True
    assert is_benign_or_local_url("https://scam-portal.invalid/login") is False

    now = dt.datetime.now(dt.UTC)
    iocs = [
        IOCRecord(
            ioc_id="ioc_xml",
            ioc_type=IOCType.URL,
            normalized_value="http://schemas.android.com/apk/res/android",
            display_value="http://schemas.android.com/apk/res/android",
            raw_value_hash="a" * 64,
            source_tool_call_id="tc_1",
            discovered_by_agent="re_agent",
            pivot_depth=0,
            confidence=ConfidenceLevel.HIGH,
            provider_mode=ProviderMode.DEMO_FIXTURE,
            first_seen_utc=now,
        ),
        IOCRecord(
            ioc_id="ioc_local",
            ioc_type=IOCType.URL,
            normalized_value="http://127.0.0.1:8090/kseb-kyc",
            display_value="http://127.0.0.1:8090/kseb-kyc",
            raw_value_hash="b" * 64,
            source_tool_call_id="tc_1",
            discovered_by_agent="re_agent",
            pivot_depth=0,
            confidence=ConfidenceLevel.HIGH,
            provider_mode=ProviderMode.DEMO_FIXTURE,
            first_seen_utc=now,
        ),
        IOCRecord(
            ioc_id="ioc_real",
            ioc_type=IOCType.URL,
            normalized_value="https://fake-kyc-portal.invalid/otp",
            display_value="https://fake-kyc-portal.invalid/otp",
            raw_value_hash="c" * 64,
            source_tool_call_id="tc_1",
            discovered_by_agent="re_agent",
            pivot_depth=0,
            confidence=ConfidenceLevel.HIGH,
            provider_mode=ProviderMode.DEMO_FIXTURE,
            first_seen_utc=now,
        ),
    ]
    state: Any = {"iocs": iocs, "pivoted_ioc_ids": [], "pivot_depth": 0}
    selected = select_pivotable_iocs(state, ignore_approval=True)
    assert [i.ioc_id for i in selected] == ["ioc_real"]


def test_ledger_get_entry_by_seq_o1(tmp_path: Path) -> None:
    ledger = SQLiteForensicLedger(tmp_path / "ledger.db")
    e1 = ledger.append(
        case_id="C1",
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.OFFICER,
        actor_id="IO-1",
        tool_call_id="tc_1",
        input_sha256="a" * 64,
        output_sha256="b" * 64,
    )
    e2 = ledger.append(
        case_id="C1",
        event_type=LedgerEventType.TOOL_CALL,
        actor_type=ActorType.MCP_TOOL,
        actor_id="mcp.tool",
        tool_call_id="tc_2",
        input_sha256="c" * 64,
        output_sha256="d" * 64,
    )
    found = ledger.get_entry_by_seq(e1.seq_id)
    assert found is not None and found.entry_hash == e1.entry_hash
    found2 = ledger.get_entry_by_seq(e2.seq_id)
    assert found2 is not None and found2.tool_call_id == "tc_2"
    assert ledger.get_entry_by_seq(9999) is None


def test_legal_notice_markdown_preserves_header_hard_breaks() -> None:
    lead = RankedLead(
        rank=1,
        target_entity_type="BankAccount",
        target_value="DEMO0000101:ACCT_01",
        legal_recipient="Bank Nodal Officer",
        legal_basis="Section 94 BNSS, 2023",
        expected_unmasking_value="KYC & IP logs",
        confidence=ConfidenceLevel.HIGH,
        effort_tier="low_24h",
        cited_tool_call_ids=["tc_123"],
        rationale="Primary mule sink",
        provider_mode=ProviderMode.DEMO_FIXTURE,
    )
    notice = build_draft_notice(
        case_id="CASE-HB",
        lead=lead,
        officer_unit="Cyberdome",
        crime_category="fake_govt_utility_apk",
    )
    assert notice is not None
    assert "**Authority:** Notice under Section 94" in notice.body_markdown
    assert "  \n**Reference Case ID:**" in notice.body_markdown
    assert "  \n**Issuing Unit:**" in notice.body_markdown
    assert "  \n**FIR / GD Ref:**" in notice.body_markdown


def test_scanned_pdf_triggers_ocr_fallback_path(monkeypatch: Any) -> None:
    # Build blank image-only PDF with zero text layer.
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.rect(50, 700, 100, 50)
    c.showPage()
    c.save()
    pdf_bytes = buf.getvalue()

    import adhiksha.security.pdf_extractor as mod

    monkeypatch.setattr(
        mod,
        "_ocr_scanned_pdf",
        lambda _b: ("UTR 436300009999 paid to mule.ocr@okfake phone +919876543210", []),
    )
    res = extract_text_from_pdf(
        pdf_bytes,
        artifact_id="art_scan",
        source_tool_call_id="tc_scan",
        execution_mode=ExecutionMode.DEMO,
    )
    assert res.is_scanned_pdf is True
    assert res.engine == "pypdf+pdftoppm+tesseract"
    assert "scanned_pdf_ocr_applied" in res.warnings
    assert "436300009999" in res.extracted_utrs
    assert "mule.ocr@okfake" in res.extracted_upis
