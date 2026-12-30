"""Deterministic BNSS 2023 Section 94 & I4C draft legal notice templates.

Every generated notice carries the non-removable watermark:
DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from adhiksha.schemas.action import (
    DRAFT_NOTICE_WATERMARK,
    DraftLegalNotice,
    LegalAuthorityType,
    RankedLead,
)


def _notice_id(case_id: str, authority_type: str, target_value: str) -> str:
    digest = hashlib.sha256(f"{case_id}|{authority_type}|{target_value}".encode()).hexdigest()[:10]
    return f"NTC-{case_id}-{digest.upper()}"


def authority_for_entity(entity_type: str) -> tuple[LegalAuthorityType, str, str]:
    """Map graph node type to (authority_type, recipient_category, recipient_placeholder)."""
    etype = entity_type.lower()
    if etype in {"bankaccount", "upi_id"}:
        return (
            "BNSS_94_BANK_KYC",
            "Bank / PSP Nodal Officer",
            "[BANK / NPCI / PSP NODAL OFFICER — NAME & EMAIL]",
        )
    if etype == "phonenumber":
        return (
            "BNSS_94_TSP_CDR",
            "Telecom Service Provider Nodal Officer",
            "[TSP NODAL OFFICER — CIRCLE OFFICE]",
        )
    if etype == "domain":
        return (
            "BNSS_94_REGISTRAR",
            "Domain Registrar Abuse / Legal Desk",
            "[REGISTRAR LEGAL COMPLIANCE DESK]",
        )
    if etype == "ip":
        return (
            "BNSS_94_HOSTING_IP",
            "Cloud / Hosting Provider Abuse Desk",
            "[HOSTING PROVIDER LEGAL / ABUSE DESK]",
        )
    if etype in {"cryptowallet"}:
        return (
            "BNSS_94_EXCHANGE_KYC",
            "VASP / Crypto Exchange Compliance Desk",
            "[EXCHANGE COMPLIANCE / FIU-IND NODAL OFFICER]",
        )
    if etype in {"telegrambot", "firebasedb", "signingcert", "alias"}:
        return (
            "BNSS_94_INTERMEDIARY_PLATFORM",
            "Intermediary / Cloud Platform Legal Desk",
            "[PLATFORM GRIEVANCE / LAW-ENFORCEMENT PORTAL]",
        )
    return (
        "I4C_CFCFRMS_LINKAGE",
        "I4C / CFCFRMS State Cyber Cell",
        "[I4C / NCRP / STATE CYBER CELL NODAL DESK]",
    )


def build_draft_notice(
    *,
    case_id: str,
    lead: RankedLead,
    officer_unit: str,
    crime_category: str,
    syndicate_id: str | None = None,
    allowed_authority_types: set[str] | None = None,
) -> DraftLegalNotice | None:
    authority_type, recipient_category, recipient_placeholder = authority_for_entity(
        lead.target_entity_type
    )
    if allowed_authority_types is not None and authority_type not in allowed_authority_types:
        return None

    notice_id = _notice_id(case_id, authority_type, lead.target_value)
    syndicate_line = f" | Linked Cluster: {syndicate_id}" if syndicate_id else ""
    statutory_ref = (
        "MHA I4C / CFCFRMS Inter-Agency Intelligence Linkage Request"
        if authority_type == "I4C_CFCFRMS_LINKAGE"
        else "Notice under Section 94, Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023"
    )
    simulated_banner = (
        "\n> **SIMULATED / DEMO NOTICE:** Generated from synthetic/mock evidence; DO NOT transmit externally.\n"
        if lead.provider_mode.value in {"mock", "demo_fixture"}
        else ""
    )

    body = (
        f"# {DRAFT_NOTICE_WATERMARK}\n"
        f"{simulated_banner}\n"
        f"**Authority:** {statutory_ref}  \n"
        f"**Reference Case ID:** {case_id}{syndicate_line}  \n"
        f"**Issuing Unit:** {officer_unit}  \n"
        f"**FIR / GD Ref:** `[INVESTIGATING OFFICER TO FILL]`  \n"
        f"**To:** {recipient_placeholder} ({recipient_category})\n\n"
        f"## Subject\n"
        f"Request for preservation and production of subscriber/KYC/technical records pertaining to "
        f"`{lead.target_value}` ({lead.target_entity_type}) — Suspected {crime_category}\n\n"
        f"## Request Details\n"
        f"In connection with the investigation of the above-referenced cybercrime matter, records linked to "
        f"the following validated indicator are requested strictly for lawful investigative verification:\n\n"
        f"- **Target Indicator:** `{lead.target_value}` ({lead.target_entity_type})\n"
        f"- **Requested Information:** {lead.expected_unmasking_value}\n"
        f"- **Cited Evidence Tool IDs:** {', '.join(lead.cited_tool_call_ids) or 'pending_verification'}\n"
        f"- **Rationale:** {lead.rationale}\n\n"
        f"Kindly preserve all relevant logs and transmit certified digital records accompanied by a "
        f"certificate under **Section 63 of the Bharatiya Sakshya Adhiniyam (BSA), 2023**.\n\n"
        f"---\n"
        f"**Investigating Officer Signature:** `[TO BE SIGNED AFTER APPROVAL]`  \n"
        f"**Name / Badge ID:** `[INVESTIGATING OFFICER TO FILL]`  \n"
        f"**Watermark:** {DRAFT_NOTICE_WATERMARK}\n"
    )

    return DraftLegalNotice(
        notice_id=notice_id,
        case_id=case_id,
        authority_type=authority_type,
        recipient_category=recipient_category,
        recipient_placeholder=recipient_placeholder,
        subject=f"Sec 94 BNSS Data Request — {lead.target_entity_type}: {lead.target_value}",
        cited_iocs=[lead.target_value],
        cited_tool_call_ids=list(lead.cited_tool_call_ids),
        body_markdown=body,
        watermark=DRAFT_NOTICE_WATERMARK,
    )


def generate_draft_notices(
    *,
    case_id: str,
    leads: Sequence[RankedLead],
    officer_unit: str,
    crime_category: str,
    syndicate_id: str | None = None,
    approved_recipient_ids: Sequence[str] | None = None,
    max_notices: int = 6,
) -> list[DraftLegalNotice]:
    allowed_set = set(approved_recipient_ids) if approved_recipient_ids is not None else None
    notices: list[DraftLegalNotice] = []
    seen_targets: set[str] = set()
    for lead in leads:
        if len(notices) >= max_notices:
            break
        if lead.target_value in seen_targets:
            continue
        if allowed_set is not None and lead.target_value not in allowed_set:
            continue
        notice = build_draft_notice(
            case_id=case_id,
            lead=lead,
            officer_unit=officer_unit,
            crime_category=crime_category,
            syndicate_id=syndicate_id,
        )
        if notice is not None:
            seen_targets.add(lead.target_value)
            notices.append(notice)
    return notices
