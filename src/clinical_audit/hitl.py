"""Durable SQLite Clinician Human-in-the-Loop (HITL) Review Queue.

Enforces lifecycle transitions (PENDING -> APPROVED | OVERRIDDEN | ESCALATED,
and ESCALATED -> APPROVED | OVERRIDDEN), mandatory clinical rationale capture,
and 21 CFR Part 11 electronic signature manifestations with HMAC-SHA256 binding.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from clinical_audit.phi import RedactionReceipt
from clinical_audit.triage import TriageDecision, VitalsInput
from clinical_audit.vault import (
    AuditVault,
    canonical_json,
    sha256_hex,
    verify_signature_binding,
)

CaseStatus = Literal["PENDING", "APPROVED", "OVERRIDDEN", "ESCALATED"]
SignDecision = Literal["APPROVED", "OVERRIDDEN", "ESCALATED"]

_DEFAULT_MEANINGS: dict[str, str] = {
    "APPROVED": "Clinical Review Approval — Clinician approves proposed triage disposition",
    "OVERRIDDEN": "Clinical Override — Clinician supersedes AI triage disposition with documented rationale",
    "ESCALATED": "Clinical Escalation — Clinician escalates case for immediate specialist/attending evaluation",
}

_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "PENDING": {"APPROVED", "OVERRIDDEN", "ESCALATED"},
    "ESCALATED": {"APPROVED", "OVERRIDDEN"},
    "APPROVED": set(),
    "OVERRIDDEN": set(),
}


@dataclass(frozen=True)
class ElectronicSignature:
    """21 CFR Part 11 §11.50 & §11.70 electronic signature manifestation."""

    signature_id: str
    case_id: str
    decision: SignDecision
    rationale: str
    signer_name: str
    signer_id: str
    signer_role: str
    signed_at_utc: str
    signature_meaning: str
    record_hash: str
    signature_hmac: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HITLCase:
    """De-identified clinical case in the clinician review queue."""

    case_id: str
    created_at_utc: str
    updated_at_utc: str
    status: CaseStatus
    sanitized_note: str
    vitals: dict[str, Any]
    phi_receipt: dict[str, Any]
    triage: dict[str, Any]
    clinician_disposition: str | None = None
    signatures: list[ElectronicSignature] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": self.updated_at_utc,
            "status": self.status,
            "sanitized_note": self.sanitized_note,
            "vitals": self.vitals,
            "phi_receipt": self.phi_receipt,
            "triage": self.triage,
            "clinician_disposition": self.clinician_disposition,
            "signatures": [s.to_dict() for s in self.signatures],
        }


class ClinicianReviewQueue:
    """SQLite-backed Clinician HITL Queue synchronized with the immutable AuditVault."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        vault: AuditVault | None = None,
        signing_secret: str = "clinical-audit-cfr11-dev-signing-key",
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault = vault or AuditVault(self.db_path)
        self._signing_secret = signing_secret
        self._init_schema()

    @property
    def signing_secret(self) -> str:
        return self._signing_secret

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS hitl_cases (
                    case_id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    status TEXT NOT NULL,
                    acuity TEXT NOT NULL,
                    abstained INTEGER NOT NULL,
                    sanitized_note TEXT NOT NULL,
                    vitals_json TEXT NOT NULL,
                    phi_receipt_json TEXT NOT NULL,
                    triage_json TEXT NOT NULL,
                    clinician_disposition TEXT
                );

                CREATE TABLE IF NOT EXISTS hitl_signatures (
                    signature_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    signer_name TEXT NOT NULL,
                    signer_id TEXT NOT NULL,
                    signer_role TEXT NOT NULL,
                    signed_at_utc TEXT NOT NULL,
                    signature_meaning TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    signature_hmac TEXT NOT NULL,
                    FOREIGN KEY (case_id) REFERENCES hitl_cases(case_id)
                );
                """
            )

    def enqueue_case(
        self,
        *,
        sanitized_note: str,
        vitals: VitalsInput,
        phi_receipt: RedactionReceipt,
        triage: TriageDecision,
        actor_id: str = "triage-engine-v1",
    ) -> HITLCase:
        """Persist a de-identified clinical case into the HITL queue and log to AuditVault."""
        case_id = f"case-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        vitals_dict = vitals.to_dict()
        phi_dict = phi_receipt.to_dict()
        triage_dict = triage.to_dict()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hitl_cases (
                    case_id, created_at_utc, updated_at_utc, status,
                    acuity, abstained, sanitized_note, vitals_json,
                    phi_receipt_json, triage_json, clinician_disposition
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    case_id,
                    now,
                    now,
                    "PENDING",
                    triage.acuity,
                    1 if triage.abstained else 0,
                    sanitized_note,
                    canonical_json(vitals_dict),
                    canonical_json(phi_dict),
                    canonical_json(triage_dict),
                ),
            )
            conn.commit()

        self.vault.append_event(
            event_type="PHI_DEIDENTIFIED",
            actor_id="phi-safe-harbor-engine",
            actor_role="SYSTEM",
            case_id=case_id,
            payload={
                "receipt_id": phi_receipt.receipt_id,
                "mode": phi_receipt.mode,
                "original_sha256": phi_receipt.original_sha256,
                "redacted_sha256": phi_receipt.redacted_sha256,
                "total_redactions": phi_receipt.total_redactions,
                "entity_counts": phi_receipt.entity_counts,
            },
        )

        self.vault.append_event(
            event_type="TRIAGE_ABSTENTION_ESCALATED" if triage.abstained else "TRIAGE_PROPOSAL_QUEUED",
            actor_id=actor_id,
            actor_role="AI_DECISION_SUPPORT",
            case_id=case_id,
            payload={
                "acuity": triage.acuity,
                "decision_status": triage.decision_status,
                "abstained": triage.abstained,
                "calibrated_confidence": triage.calibrated_confidence,
                "confidence_threshold": triage.confidence_threshold,
                "abstention_reasons": triage.abstention_reasons,
                "red_flags": triage.red_flags,
                "vital_conflicts": triage.vital_conflicts,
                "ood_signals": triage.ood_signals,
                "autonomous_order_finalized": False,
                "requires_clinician_signoff": True,
            },
        )

        return HITLCase(
            case_id=case_id,
            created_at_utc=now,
            updated_at_utc=now,
            status="PENDING",
            sanitized_note=sanitized_note,
            vitals=vitals_dict,
            phi_receipt=phi_dict,
            triage=triage_dict,
            clinician_disposition=None,
            signatures=[],
        )

    def _row_to_case(self, row: sqlite3.Row, signatures: list[ElectronicSignature]) -> HITLCase:
        return HITLCase(
            case_id=str(row["case_id"]),
            created_at_utc=str(row["created_at_utc"]),
            updated_at_utc=str(row["updated_at_utc"]),
            status=str(row["status"]),  # type: ignore[arg-type]
            sanitized_note=str(row["sanitized_note"]),
            vitals=json.loads(str(row["vitals_json"])),
            phi_receipt=json.loads(str(row["phi_receipt_json"])),
            triage=json.loads(str(row["triage_json"])),
            clinician_disposition=(
                str(row["clinician_disposition"])
                if row["clinician_disposition"] is not None
                else None
            ),
            signatures=signatures,
        )

    def _get_case_signatures(
        self, conn: sqlite3.Connection, case_id: str
    ) -> list[ElectronicSignature]:
        rows = conn.execute(
            "SELECT * FROM hitl_signatures WHERE case_id = ? ORDER BY signed_at_utc ASC",
            (case_id,),
        ).fetchall()
        return [
            ElectronicSignature(
                signature_id=str(r["signature_id"]),
                case_id=str(r["case_id"]),
                decision=str(r["decision"]),  # type: ignore[arg-type]
                rationale=str(r["rationale"]),
                signer_name=str(r["signer_name"]),
                signer_id=str(r["signer_id"]),
                signer_role=str(r["signer_role"]),
                signed_at_utc=str(r["signed_at_utc"]),
                signature_meaning=str(r["signature_meaning"]),
                record_hash=str(r["record_hash"]),
                signature_hmac=str(r["signature_hmac"]),
            )
            for r in rows
        ]

    def get_case(self, case_id: str) -> HITLCase | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM hitl_cases WHERE case_id = ?", (case_id,)
            ).fetchone()
            if row is None:
                return None
            sigs = self._get_case_signatures(conn, case_id)
            return self._row_to_case(row, sigs)

    def list_cases(
        self,
        *,
        status: str | None = None,
        acuity: str | None = None,
    ) -> list[HITLCase]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if acuity:
            clauses.append("acuity = ?")
            params.append(acuity.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM hitl_cases {where_sql} ORDER BY created_at_utc DESC",
                params,
            ).fetchall()
            return [
                self._row_to_case(r, self._get_case_signatures(conn, str(r["case_id"])))
                for r in rows
            ]

    def list_all_signatures(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM hitl_signatures ORDER BY signed_at_utc ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def sign_case(
        self,
        *,
        case_id: str,
        decision: SignDecision,
        rationale: str,
        signer_name: str,
        signer_id: str,
        signer_role: str,
        clinician_disposition: str | None = None,
        signature_meaning: str | None = None,
    ) -> tuple[HITLCase, ElectronicSignature]:
        """Record a clinician review decision with 21 CFR Part 11 electronic signature."""
        if decision not in ("APPROVED", "OVERRIDDEN", "ESCALATED"):
            raise ValueError(f"Invalid clinician decision: {decision!r}")

        cleaned_rationale = rationale.strip()
        if len(cleaned_rationale) < 10:
            raise ValueError("Mandatory clinical rationale must be at least 10 characters.")
        if not signer_name.strip() or not signer_id.strip() or not signer_role.strip():
            raise ValueError("signer_name, signer_id, and signer_role are required for 21 CFR Part 11 signature.")

        case = self.get_case(case_id)
        if case is None:
            raise KeyError(f"Case not found: {case_id}")

        allowed = _ALLOWED_TRANSITIONS.get(case.status, set())
        if decision not in allowed:
            raise ValueError(
                f"Invalid state transition from {case.status} to {decision} for case {case_id}"
            )

        meaning = (signature_meaning or _DEFAULT_MEANINGS[decision]).strip()
        signed_at_utc = datetime.now(timezone.utc).isoformat()
        signature_id = f"sig-{uuid.uuid4().hex[:12]}"

        final_disposition = (
            clinician_disposition.strip()
            if clinician_disposition and clinician_disposition.strip()
            else case.triage.get("recommended_disposition", "")
        )

        # Cryptographically bind the signature to the exact clinical record snapshot
        record_hash = sha256_hex(
            canonical_json(
                {
                    "case_id": case.case_id,
                    "sanitized_note": case.sanitized_note,
                    "vitals": case.vitals,
                    "triage": case.triage,
                    "decision": decision,
                    "clinician_disposition": final_disposition,
                    "rationale": cleaned_rationale,
                }
            )
        )

        sig_payload = canonical_json(
            {
                "signature_id": signature_id,
                "case_id": case_id,
                "decision": decision,
                "rationale": cleaned_rationale,
                "signer_name": signer_name.strip(),
                "signer_id": signer_id.strip(),
                "signer_role": signer_role.strip(),
                "signed_at_utc": signed_at_utc,
                "signature_meaning": meaning,
                "record_hash": record_hash,
            }
        )
        signature_hmac = hmac.new(
            self._signing_secret.encode("utf-8"),
            sig_payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        signature = ElectronicSignature(
            signature_id=signature_id,
            case_id=case_id,
            decision=decision,
            rationale=cleaned_rationale,
            signer_name=signer_name.strip(),
            signer_id=signer_id.strip(),
            signer_role=signer_role.strip(),
            signed_at_utc=signed_at_utc,
            signature_meaning=meaning,
            record_hash=record_hash,
            signature_hmac=signature_hmac,
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hitl_signatures (
                    signature_id, case_id, decision, rationale,
                    signer_name, signer_id, signer_role, signed_at_utc,
                    signature_meaning, record_hash, signature_hmac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    signature.signature_id,
                    signature.case_id,
                    signature.decision,
                    signature.rationale,
                    signature.signer_name,
                    signature.signer_id,
                    signature.signer_role,
                    signature.signed_at_utc,
                    signature.signature_meaning,
                    signature.record_hash,
                    signature.signature_hmac,
                ),
            )
            conn.execute(
                """
                UPDATE hitl_cases
                SET status = ?, updated_at_utc = ?, clinician_disposition = ?
                WHERE case_id = ?
                """,
                (decision, signed_at_utc, final_disposition, case_id),
            )
            conn.commit()

        self.vault.append_event(
            event_type=f"CLINICIAN_SIGN_OFF_{decision}",
            actor_id=signature.signer_id,
            actor_role=signature.signer_role,
            case_id=case_id,
            payload={
                "signature_id": signature.signature_id,
                "signer_name": signature.signer_name,
                "decision": decision,
                "signature_meaning": signature.signature_meaning,
                "record_hash": signature.record_hash,
                "signature_hmac": signature.signature_hmac,
                "rationale_sha256": sha256_hex(cleaned_rationale),
                "clinician_disposition": final_disposition,
            },
        )
        self.vault.create_checkpoint()

        updated_case = self.get_case(case_id)
        assert updated_case is not None
        return updated_case, signature

    def verify_all_signatures(self) -> tuple[bool, list[str]]:
        """Verify HMAC-SHA256 bindings for every electronic signature in SQLite."""
        errors: list[str] = []
        for sig in self.list_all_signatures():
            if not verify_signature_binding(sig, self._signing_secret):
                errors.append(f"Signature HMAC mismatch for {sig['signature_id']}")
        return len(errors) == 0, errors
