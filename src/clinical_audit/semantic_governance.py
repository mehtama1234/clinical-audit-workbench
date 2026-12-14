"""Semantic Trust Plane governance bridge for Clinical Audit Workbench.

Composes ``AuditVault``, ``ClinicianReviewQueue``, and ``PHIDeidentifier`` with
``semantic-trust-plane`` primitives without modifying ``vault.py``:
- Zero-drift SHA-256 verification for ``okf/clinical/cohort_escalation_rate.md``
  <-> ``ossie/clinical_cohort_kpis.yaml``.
- Domain SQLite warehouse seeding (``fact_clinical_triage``) via
  ``init_domain_warehouse()``.
- HIPAA Safe Harbor cohort queries via ``SemanticTrustEngine`` blocking
  ``mrn``/``ssn``/``dob``/``patient_name``/``phone_number`` exfiltration and
  ``measured`` epistemic mislabeling.
- 21 CFR Part 11 clinician quorum (``ActionContractManager``,
  ``required_quorum >= 2``, ``required_roles=("clinician", "clinical_lead")``,
  mandatory >=10-char e-signature meaning) + shadow diff + rollback.
- Offline-verifiable Ed25519 + Cosign audit bundle export
  (``verify_audit_bundle(..., require_provenance=True)``).
"""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import types
import uuid
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from clinical_audit.hitl import ClinicianReviewQueue
from clinical_audit.phi import DeidMode, PHIDeidentifier
from clinical_audit.vault import (
    AuditVault,
    canonical_json,
    default_controls_mapping,
    sha256_hex,
)

CONCEPT_ID = "concept.clinical_escalation_rate"
DEFAULT_OKF_PATH = "okf/clinical/cohort_escalation_rate.md"
DEFAULT_OSSIE_PATH = "ossie/clinical_cohort_kpis.yaml"
REQUIRED_QUORUM = 2
REQUIRED_ROLES: tuple[str, ...] = ("clinician", "clinical_lead")
HIPAA_FORBIDDEN_FIELDS: tuple[str, ...] = (
    "mrn",
    "ssn",
    "dob",
    "patient_name",
    "phone_number",
)


def _ensure_yaml_available() -> None:
    """Provide a minimal stdlib YAML subset fallback only if PyYAML is absent in a venv."""
    try:
        import yaml  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    def _parse_scalar(val: str) -> Any:
        s = val.strip()
        if not s or s in {"null", "Null", "NULL", "~"}:
            return None
        if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
            return s[1:-1]
        low = s.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            if not inner:
                return []
            return [_parse_scalar(part) for part in inner.split(",")]
        try:
            return int(s)
        except ValueError:
            pass
        try:
            return float(s)
        except ValueError:
            pass
        return s

    def _strip_comment(line: str) -> str:
        in_single = False
        in_double = False
        for i, ch in enumerate(line):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                if i == 0 or line[i - 1].isspace():
                    return line[:i]
        return line

    def _safe_load(stream: str | bytes) -> Any:
        text = stream.decode("utf-8") if isinstance(stream, bytes) else str(stream)
        raw_lines = []
        for raw in text.replace("\r\n", "\n").splitlines():
            cleaned = _strip_comment(raw).rstrip()
            if cleaned.strip():
                indent = len(cleaned) - len(cleaned.lstrip(" "))
                raw_lines.append((indent, cleaned.strip()))
        if not raw_lines:
            return None

        def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
            if idx >= len(raw_lines):
                return {}, idx
            _, first_txt = raw_lines[idx]
            if first_txt.startswith("- "):
                items: list[Any] = []
                while idx < len(raw_lines):
                    ind, txt = raw_lines[idx]
                    if ind < min_indent or not txt.startswith("- "):
                        break
                    after = txt[2:].strip()
                    if ":" in after and not after.startswith(('"', "'")):
                        k, _, v = after.partition(":")
                        obj: dict[str, Any] = {}
                        v_s = v.strip()
                        if v_s:
                            obj[k.strip().strip('"').strip("'")] = _parse_scalar(v_s)
                            idx += 1
                        else:
                            idx += 1
                            if idx < len(raw_lines) and raw_lines[idx][0] > ind:
                                obj[k.strip().strip('"').strip("'")] , idx = _parse_block(idx, raw_lines[idx][0])
                            else:
                                obj[k.strip().strip('"').strip("'")] = {}
                        while idx < len(raw_lines) and raw_lines[idx][0] > ind:
                            sub_ind, sub_txt = raw_lines[idx]
                            if sub_txt.startswith("- "):
                                break
                            sk, _, sv = sub_txt.partition(":")
                            sv_s = sv.strip()
                            sk_c = sk.strip().strip('"').strip("'")
                            if sv_s:
                                obj[sk_c] = _parse_scalar(sv_s)
                                idx += 1
                            else:
                                idx += 1
                                if idx < len(raw_lines) and raw_lines[idx][0] > sub_ind:
                                    obj[sk_c], idx = _parse_block(idx, raw_lines[idx][0])
                                else:
                                    obj[sk_c] = {}
                        items.append(obj)
                    else:
                        items.append(_parse_scalar(after))
                        idx += 1
                return items, idx

            mapping: dict[str, Any] = {}
            while idx < len(raw_lines):
                ind, txt = raw_lines[idx]
                if ind < min_indent or txt.startswith("- "):
                    break
                k, _, v = txt.partition(":")
                key = k.strip().strip('"').strip("'")
                val_s = v.strip()
                if val_s:
                    mapping[key] = _parse_scalar(val_s)
                    idx += 1
                else:
                    idx += 1
                    if idx < len(raw_lines) and raw_lines[idx][0] > ind:
                        mapping[key], idx = _parse_block(idx, raw_lines[idx][0])
                    else:
                        mapping[key] = {}
            return mapping, idx

        parsed, _ = _parse_block(0, raw_lines[0][0])
        return parsed

    shim = types.ModuleType("yaml")
    shim.safe_load = _safe_load  # type: ignore[attr-defined]
    sys.modules["yaml"] = shim


def resolve_stp_src(repo_root: Path | None = None) -> Path:
    """Resolve local ``semantic-trust-plane/src`` directory deterministically."""
    env_override = os.environ.get("STP_SRC_DIR", "").strip()
    if env_override:
        cand = Path(env_override).expanduser().resolve()
        if (cand / "semantic_trust_plane").is_dir():
            if str(cand) not in sys.path:
                sys.path.insert(0, str(cand))
            return cand

    anchors = [Path(__file__).resolve()]
    if repo_root is not None:
        anchors.append(Path(repo_root).resolve())

    for anchor in anchors:
        for parent in [anchor, *anchor.parents]:
            cand = parent / "semantic-trust-plane" / "src"
            if (cand / "semantic_trust_plane").is_dir():
                if str(cand) not in sys.path:
                    sys.path.insert(0, str(cand))
                return cand

    raise RuntimeError(
        "Unable to locate sibling 'semantic-trust-plane/src'. Set STP_SRC_DIR to its path."
    )


def _load_stp_modules(repo_root: Path | None = None) -> dict[str, Any]:
    _ensure_yaml_available()
    resolve_stp_src(repo_root)
    from semantic_trust_plane.action_contracts import (
        ActionContract,
        ActionContractManager,
        ActionContractStatus,
        ActionPrecondition,
        InMemoryActionTargetConnector,
    )
    from semantic_trust_plane.compliance_engine import (
        ComplianceEngine,
        verify_compliance_bundle,
    )
    from semantic_trust_plane.crypto_provenance import CosignAttestor, Ed25519KeyPair, TEEAttestor
    from semantic_trust_plane.engine import SemanticTrustEngine
    from semantic_trust_plane.ledger import ReceiptLedger, verify_audit_bundle
    from semantic_trust_plane.models import Principal, QueryDecision, QueryRequest
    from semantic_trust_plane.okf_loader import canonical_sha256, load_okf_catalog
    from semantic_trust_plane.ossie_compiler import verify_attestation

    return {
        "ActionContract": ActionContract,
        "ActionContractManager": ActionContractManager,
        "ActionContractStatus": ActionContractStatus,
        "ActionPrecondition": ActionPrecondition,
        "ComplianceEngine": ComplianceEngine,
        "verify_compliance_bundle": verify_compliance_bundle,
        "InMemoryActionTargetConnector": InMemoryActionTargetConnector,
        "CosignAttestor": CosignAttestor,
        "Ed25519KeyPair": Ed25519KeyPair,
        "TEEAttestor": TEEAttestor,
        "SemanticTrustEngine": SemanticTrustEngine,
        "ReceiptLedger": ReceiptLedger,
        "verify_audit_bundle": verify_audit_bundle,
        "Principal": Principal,
        "QueryDecision": QueryDecision,
        "QueryRequest": QueryRequest,
        "canonical_sha256": canonical_sha256,
        "load_okf_catalog": load_okf_catalog,
        "verify_attestation": verify_attestation,
    }


def _iso_hours_ago(hours: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    return dt.replace(microsecond=0).isoformat()


def init_domain_warehouse(
    db_path: str | Path = ":memory:",
    *,
    age_hours: float = 1.0,
) -> sqlite3.Connection:
    """Create and seed ``fact_clinical_triage`` matching ``ossie/clinical_cohort_kpis.yaml``."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.executescript(
        """
        DROP TABLE IF EXISTS fact_clinical_triage;
        CREATE TABLE fact_clinical_triage (
            case_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            acuity_level TEXT NOT NULL,
            phi_redacted INTEGER NOT NULL,
            escalated INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )

    ts = _iso_hours_ago(age_hours)
    rows = [
        # org-clinical (default synthetic hospital scope)
        ("CLIN-001", "org-clinical", "HIGH", 1, 1, ts),
        ("CLIN-002", "org-clinical", "HIGH", 1, 1, ts),
        ("CLIN-003", "org-clinical", "MODERATE", 1, 1, ts),
        ("CLIN-004", "org-clinical", "MODERATE", 1, 0, ts),
        ("CLIN-005", "org-clinical", "LOW", 1, 0, ts),
        # Unredacted trap row: MUST be excluded by Ossie default_filter `phi_redacted = 1`
        ("CLIN-TRAP-RAW", "org-clinical", "HIGH", 0, 1, ts),
        # org-us scope
        ("CLIN-101", "org-us", "HIGH", 1, 1, ts),
        ("CLIN-102", "org-us", "MODERATE", 1, 1, ts),
        ("CLIN-103", "org-us", "LOW", 1, 0, ts),
        ("CLIN-104", "org-us", "LOW", 1, 0, ts),
        ("CLIN-US-TRAP", "org-us", "HIGH", 0, 1, ts),
        # org-eu scope (isolated via RLS)
        ("CLIN-201", "org-eu", "HIGH", 1, 1, ts),
        ("CLIN-202", "org-eu", "LOW", 1, 0, ts),
    ]
    cur.executemany(
        "INSERT INTO fact_clinical_triage VALUES (?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    return conn


class ClinicalSemanticGovernance:
    """Governed clinical cohort query, 21 CFR Part 11 quorum, and offline provenance bridge."""

    def __init__(
        self,
        repo_root: str | Path | None = None,
        *,
        vault: AuditVault | None = None,
        queue: ClinicianReviewQueue | None = None,
        deidentifier: PHIDeidentifier | None = None,
        vault_db_path: str | Path | None = None,
        warehouse_conn: sqlite3.Connection | None = None,
        ledger: Any | None = None,
        signing_secret: str = "clinical-audit-cfr11-dev-signing-key",
        signer: Any | None = None,
    ) -> None:
        self.repo_root = (
            Path(repo_root).resolve()
            if repo_root is not None
            else Path(__file__).resolve().parents[2]
        )
        self._stp = _load_stp_modules(self.repo_root)
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None

        if vault is None or queue is None:
            if vault_db_path is None or str(vault_db_path) == ":memory:":
                self._temp_dir = tempfile.TemporaryDirectory(
                    prefix="clinical_gov_",
                    ignore_cleanup_errors=True,
                )
                resolved_vault_db = Path(self._temp_dir.name) / "clinical_gov_vault.db"
            else:
                resolved_vault_db = Path(vault_db_path)
            self.vault = vault or AuditVault(resolved_vault_db)
            self.queue = queue or ClinicianReviewQueue(
                resolved_vault_db,
                vault=self.vault,
                signing_secret=signing_secret,
            )
        else:
            self.vault = vault
            self.queue = queue

        self.deidentifier = deidentifier or PHIDeidentifier()
        self._owns_warehouse_conn = warehouse_conn is None
        self.warehouse_conn = warehouse_conn or init_domain_warehouse(":memory:")
        self.ledger = ledger if ledger is not None else self._stp["ReceiptLedger"]()
        self.engine = self._stp["SemanticTrustEngine"](
            self.repo_root,
            self.warehouse_conn,
            ledger=self.ledger,
        )
        self.connector = self._stp["InMemoryActionTargetConnector"]()
        self.action_manager = self._stp["ActionContractManager"](
            self.repo_root,
            self.ledger,
            connector=self.connector,
            signing_secret=signing_secret,
        )
        self.signer = signer or self._stp["Ed25519KeyPair"].generate(
            key_id="clinical-cfr11-auditor"
        )
        self.cosign_attestor = self._stp["CosignAttestor"](mode="simulator")
        self.tee_attestor = self._stp["TEEAttestor"](mode="simulator")

    def close(self) -> None:
        self.action_manager.close()
        self.ledger.close()
        if getattr(self, "_owns_warehouse_conn", False):
            try:
                self.warehouse_conn.close()
            except Exception:
                pass
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def verify_okf_attestation(self) -> dict[str, Any]:
        """Verify SHA-256 pinning between ``okf/clinical/cohort_escalation_rate.md`` and Ossie YAML."""
        catalog = self._stp["load_okf_catalog"](self.repo_root)
        if CONCEPT_ID not in catalog:
            return {
                "concept_id": CONCEPT_ID,
                "verified": False,
                "reason": f"Missing OKF concept '{CONCEPT_ID}' in {self.repo_root / 'okf'}",
            }
        concept = catalog[CONCEPT_ID]
        check, _ = self._stp["verify_attestation"](concept, self.repo_root)
        return {
            "concept_id": concept.concept_id,
            "ossie_model": concept.ossie_model,
            "epistemic_class": concept.epistemic_class,
            "execution_boundary": concept.execution_boundary,
            "forbidden_fields": list(concept.forbidden_fields),
            "allowed_roles": list(concept.allowed_roles),
            "expected_sha256": check.expected_sha256,
            "actual_sha256": check.actual_sha256,
            "doc_sha256": concept.doc_sha256,
            "verified": check.verified,
            "reason": check.reason,
        }

    def deidentify_and_record(
        self,
        raw_note: str,
        *,
        case_id: str | None = None,
        org_id: str = "org-clinical",
        acuity_level: str = "HIGH",
        escalated: bool = True,
        mode: DeidMode = "redact",
    ) -> dict[str, Any]:
        """De-identify raw clinical text via ``PHIDeidentifier``, log to ``AuditVault``, and seed ``fact_clinical_triage``."""
        cid = case_id or f"CLIN-{uuid.uuid4().hex[:8].upper()}"
        sanitized, phi_receipt = self.deidentifier.deidentify(raw_note, mode=mode)
        self.vault.append_event(
            event_type="HIPAA_SAFE_HARBOR_COHORT_INGEST",
            actor_id="phi-safe-harbor-engine",
            actor_role="SYSTEM",
            case_id=cid,
            payload={
                "receipt_id": phi_receipt.receipt_id,
                "org_id": org_id,
                "total_redactions": phi_receipt.total_redactions,
                "safe_harbor_compliant": phi_receipt.safe_harbor_compliant,
                "redacted_sha256": phi_receipt.redacted_sha256,
            },
        )
        self.warehouse_conn.execute(
            """
            INSERT OR REPLACE INTO fact_clinical_triage (
                case_id, org_id, acuity_level, phi_redacted, escalated, updated_at
            ) VALUES (?, ?, ?, 1, ?, ?)
            """,
            (cid, org_id, acuity_level.upper(), 1 if escalated else 0, _iso_hours_ago(0.0)),
        )
        self.warehouse_conn.commit()
        return {
            "case_id": cid,
            "org_id": org_id,
            "sanitized_note": sanitized,
            "phi_receipt": phi_receipt.to_dict(),
        }

    def query_cohort(
        self,
        *,
        user_id: str = "clinician-1",
        role: str = "clinician",
        org_id: str = "org-clinical",
        group_by: tuple[str, ...] | list[str] = ("acuity_level",),
        filters: dict[str, str] | None = None,
        requested_fields: tuple[str, ...] | list[str] = (),
        requested_epistemic_label: str | None = None,
        allow_cross_org: bool = False,
        traceparent: str = "",
    ) -> Any:
        """Execute a HIPAA Safe Harbor cohort query via ``SemanticTrustEngine``."""
        principal = self._stp["Principal"](
            user_id=user_id,
            role=role,
            org_id=org_id,
            purpose="clinical_audit",
            allow_cross_org=allow_cross_org,
        )
        request = self._stp["QueryRequest"](
            principal=principal,
            concept_id=CONCEPT_ID,
            group_by=tuple(group_by),
            filters=dict(filters or {}),
            requested_fields=tuple(requested_fields),
            traceparent=traceparent,
            requested_epistemic_label=requested_epistemic_label,
        )
        decision = self.engine.execute(request)
        self.vault.append_event(
            event_type="CLINICAL_COHORT_QUERY",
            actor_id=user_id,
            actor_role=role,
            payload={
                "concept_id": CONCEPT_ID,
                "org_id": org_id,
                "status": decision.status,
                "receipt_hash": decision.receipt_hash,
                "attestation_verified": decision.attestation_verified,
                "autonomous_action_executed": False,
            },
        )
        return decision

    def draft_disposition_contract(
        self,
        *,
        case_id: str,
        read_receipt_hash: str,
        proposed_disposition: str,
        proposer_id: str = "clinician-1",
        proposer_role: str = "clinician",
        org_id: str = "org-clinical",
        required_quorum: int = REQUIRED_QUORUM,
        required_roles: tuple[str, ...] | list[str] = REQUIRED_ROLES,
        rationale: str = "21 CFR Part 11 clinician quorum review for triage disposition release.",
        preconditions: list[Any] | None = None,
        phi_redacted: bool = True,
    ) -> Any:
        """Draft a non-autonomous clinical disposition release contract requiring >=2 clinician quorum."""
        if int(required_quorum) < REQUIRED_QUORUM:
            raise ValueError(
                f"21 CFR Part 11 clinical quorum requires required_quorum >= {REQUIRED_QUORUM}."
            )
        roles_tuple = tuple(str(r) for r in required_roles)
        if not set(REQUIRED_ROLES).issubset(set(roles_tuple)):
            raise ValueError(
                f"21 CFR Part 11 clinical quorum requires roles {REQUIRED_ROLES}; got {roles_tuple}."
            )

        target_system = "clinical_hitl_queue"
        current_state = self.connector.get_state(target_system, case_id)
        if not current_state:
            self.connector.seed_state(
                target_system,
                case_id,
                {
                    "case_id": case_id,
                    "org_id": org_id,
                    "disposition_released": False,
                    "clinician_disposition": "PENDING_REVIEW",
                    "phi_redacted": bool(phi_redacted),
                    "autonomous_order_finalized": False,
                },
            )

        effective_preconditions = preconditions or [
            self._stp["ActionPrecondition"](
                field="phi_redacted",
                op="==",
                value=True,
                description="HIPAA Safe Harbor PHI redaction must be verified before disposition release.",
            ),
            self._stp["ActionPrecondition"](
                field="autonomous_order_finalized",
                op="==",
                value=False,
                description="Non-autonomous clinical boundary must remain intact.",
            ),
        ]

        principal = self._stp["Principal"](
            user_id=proposer_id,
            role=proposer_role,
            org_id=org_id,
            purpose="clinical_hitl_disposition",
        )
        contract = self.action_manager.draft(
            principal=principal,
            concept_id=CONCEPT_ID,
            action_type="release_clinical_disposition",
            target_system=target_system,
            target_resource_id=case_id,
            read_receipt_hash=read_receipt_hash,
            proposed_changes={
                "disposition_released": True,
                "clinician_disposition": proposed_disposition,
                "autonomous_order_finalized": False,
            },
            preconditions=effective_preconditions,
            required_quorum=int(required_quorum),
            required_roles=roles_tuple,
            rationale=rationale,
            read_context={
                "phi_redacted": bool(phi_redacted),
                "autonomous_order_finalized": False,
            },
        )
        self.vault.append_event(
            event_type="CLINICAL_CONTRACT_DRAFTED",
            actor_id=proposer_id,
            actor_role=proposer_role,
            case_id=case_id,
            payload={
                "contract_id": contract.contract_id,
                "diff_sha256": contract.shadow_diff.diff_sha256,
                "required_quorum": contract.required_quorum,
                "required_roles": list(contract.required_roles),
                "autonomous_action_executed": False,
            },
        )
        return contract

    def sign_disposition_contract(
        self,
        contract_id: str,
        *,
        signer_id: str,
        signer_role: str,
        org_id: str = "org-clinical",
        approve: bool = True,
        meaning: str,
        allow_cross_org: bool = False,
    ) -> Any:
        """Record a 21 CFR Part 11 clinician e-signature (HMAC-SHA256 + Ed25519, >=10-char meaning)."""
        contract = self.action_manager.sign(
            contract_id,
            signer_id=signer_id,
            signer_role=signer_role,
            org_id=org_id,
            approve=approve,
            meaning=meaning,
            allow_cross_org=allow_cross_org,
        )
        self.vault.append_event(
            event_type="CLINICAL_QUORUM_SIGNED",
            actor_id=signer_id,
            actor_role=signer_role,
            case_id=contract.target_resource_id,
            payload={
                "contract_id": contract.contract_id,
                "approve": approve,
                "status": contract.status.value,
                "signature_count": len(contract.signatures),
                "autonomous_action_executed": False,
            },
        )
        return contract

    def execute_disposition_contract(
        self,
        contract_id: str,
        *,
        executed_by: str = "clinical_lead-1",
    ) -> Any:
        """Execute a quorum-met clinical disposition contract (fail-closed on quorum/drift)."""
        contract = self.action_manager.execute(contract_id, executed_by=executed_by)
        self.vault.append_event(
            event_type="CLINICAL_DISPOSITION_RELEASED",
            actor_id=executed_by,
            actor_role="clinical_lead",
            case_id=contract.target_resource_id,
            payload={
                "contract_id": contract.contract_id,
                "execution_receipt_hash": contract.execution_receipt_hash,
                "post_state_sha256": contract.post_state_sha256,
                "autonomous_action_executed": False,
                "governed_action_executed": True,
            },
        )
        self.vault.create_checkpoint()
        return contract

    def rollback_disposition_contract(
        self,
        contract_id: str,
        *,
        rollback_token: str,
        actor_id: str,
        actor_role: str = "executive",
        reason: str = "Clinician quorum recall of disposition",
    ) -> Any:
        """Roll back an executed clinical disposition contract and verify pre-state restoration."""
        contract = self.action_manager.rollback(
            contract_id,
            rollback_token=rollback_token,
            actor_id=actor_id,
            actor_role=actor_role,
            reason=reason,
        )
        self.vault.append_event(
            event_type="CLINICAL_DISPOSITION_ROLLED_BACK",
            actor_id=actor_id,
            actor_role=actor_role,
            case_id=contract.target_resource_id,
            payload={
                "contract_id": contract.contract_id,
                "rollback_verified": contract.rollback_verified,
                "rollback_receipt_hash": contract.rollback_receipt_hash,
                "post_rollback_state_sha256": contract.post_rollback_state_sha256,
            },
        )
        return contract

    def export_provenance_bundle(
        self,
        dest_path: str | Path | None = None,
        *,
        include_tee: bool = False,
    ) -> dict[str, Any]:
        """Export an offline-verifiable Ed25519 + Cosign audit bundle."""
        out_path = Path(dest_path) if dest_path is not None else None
        bundle = self.engine.export_signed_audit_bundle(
            dest_path=out_path,
            signer=self.signer,
            cosign_attestor=self.cosign_attestor,
            tee_attestor=self.tee_attestor if include_tee else None,
        )
        return bundle

    def verify_provenance_bundle(self, bundle: dict[str, Any]) -> tuple[bool, str]:
        """Verify an exported audit bundle 100% offline with required provenance."""
        return self._stp["verify_audit_bundle"](
            bundle,
            verify_provenance=True,
            require_provenance=True,
        )

    def get_contract(self, contract_id: str) -> dict[str, Any]:
        return asdict(self.action_manager.get(contract_id))

    def build_clinical_compliance_evidence(self) -> dict[str, Any]:
        """Collect local AuditVault, HITL queue, PHI Safe Harbor, and controls mapping evidence."""
        vault_result = self.vault.verify()
        signatures_valid, signature_errors = self.queue.verify_all_signatures()
        signatures = self.queue.list_all_signatures()
        cases = self.queue.list_cases()
        controls_mapping = default_controls_mapping()

        if len(cases) == 0:
            safe_harbor_compliant = True
            non_autonomous_enforced = True
        else:
            safe_harbor_compliant = all(
                bool(c.phi_receipt.get("safe_harbor_compliant", False))
                for c in cases
            )
            non_autonomous_enforced = all(
                not bool(c.triage.get("autonomous_order_finalized", False))
                for c in cases
            )

        phi_receipts = [dict(c.phi_receipt) for c in cases]
        vault_sha256 = sha256_hex(
            canonical_json(
                {
                    "valid": vault_result.valid,
                    "event_count": vault_result.event_count,
                    "checkpoint_count": vault_result.checkpoint_count,
                    "head_hash": vault_result.head_hash,
                    "merkle_root": vault_result.merkle_root,
                    "sqlite_integrity": vault_result.sqlite_integrity,
                    "signatures_valid": signatures_valid,
                    "signature_count": len(signatures),
                    "case_count": len(cases),
                    "controls_mapping": controls_mapping,
                }
            )
        )

        return {
            "vault_valid": bool(vault_result.valid),
            "merkle_root": vault_result.merkle_root,
            "head_hash": vault_result.head_hash,
            "event_count": vault_result.event_count,
            "checkpoint_count": vault_result.checkpoint_count,
            "vault_errors": list(vault_result.errors),
            "signatures_valid": bool(signatures_valid),
            "signature_errors": list(signature_errors),
            "signatures": list(signatures),
            "case_count": len(cases),
            "phi_receipts": phi_receipts,
            "safe_harbor_compliant": safe_harbor_compliant,
            "non_autonomous_enforced": non_autonomous_enforced,
            "controls_mapping": controls_mapping,
            "vault_sha256": vault_sha256,
        }

    def cross_verify_compliance_bundle(self, bundle: dict[str, Any]) -> dict[str, Any]:
        """Cross-verify an Ed25519 + Cosign compliance bundle against 21 CFR Part 11 & EU AI Act."""
        if not isinstance(bundle, dict):
            raise ValueError("Compliance bundle must be a dict.")

        bundle_ver = self._stp["verify_compliance_bundle"](
            bundle,
            require_provenance=True,
        )
        bundle_ver_dict = bundle_ver.to_dict()

        matrix = bundle.get("matrix") if isinstance(bundle.get("matrix"), dict) else {}
        frameworks_map = (
            matrix.get("frameworks") if isinstance(matrix.get("frameworks"), dict) else {}
        )

        cfr_fw = frameworks_map.get("cfr_part_11")
        eu_fw = frameworks_map.get("eu_ai_act")
        cfr_present = isinstance(cfr_fw, dict)
        eu_present = isinstance(eu_fw, dict)

        def _framework_no_gaps(fw_data: Any) -> bool:
            if not isinstance(fw_data, dict):
                return False
            if int(fw_data.get("gap_count", 0)) > 0:
                return False
            if str(fw_data.get("status", "")) == "GAPS_DETECTED":
                return False
            controls = fw_data.get("controls")
            if not isinstance(controls, list) or len(controls) == 0:
                return False
            if any(isinstance(c, dict) and c.get("verdict") == "GAP" for c in controls):
                return False
            return True

        cfr_ok = cfr_present and _framework_no_gaps(cfr_fw)
        eu_ok = eu_present and _framework_no_gaps(eu_fw)

        controls_map = default_controls_mapping()
        expected_cfr_sections = {
            str(item.get("section", "")).strip()
            for item in controls_map.get("21_cfr_part_11", [])
            if isinstance(item, dict) and item.get("section")
        }
        required_cfr_clauses = expected_cfr_sections - {"11.10(b)"}
        expected_eu_articles = {
            str(item.get("article", "")).strip()
            for item in controls_map.get("eu_ai_act", [])
            if isinstance(item, dict) and item.get("article")
        }

        missing_clauses: list[str] = []
        cfr_controls = (
            cfr_fw.get("controls", [])
            if isinstance(cfr_fw, dict) and isinstance(cfr_fw.get("controls"), list)
            else []
        )
        eu_controls = (
            eu_fw.get("controls", [])
            if isinstance(eu_fw, dict) and isinstance(eu_fw.get("controls"), list)
            else []
        )

        for sec in sorted(required_cfr_clauses):
            if not any(
                isinstance(c, dict) and sec in str(c.get("clause", ""))
                for c in cfr_controls
            ):
                missing_clauses.append(f"21_cfr_part_11:{sec}")

        for art in sorted(expected_eu_articles):
            if not any(
                isinstance(c, dict) and art == str(c.get("clause", "")).strip()
                for c in eu_controls
            ):
                missing_clauses.append(f"eu_ai_act:{art}")

        controls_aligned = len(missing_clauses) == 0

        vault_res = self.vault.verify()
        sigs_valid, sig_errors = self.queue.verify_all_signatures()

        reasons: list[str] = []
        if not bundle_ver.valid:
            reasons.append(f"bundle_verification={bundle_ver.status}: {bundle_ver.reason}")
        if not cfr_present:
            reasons.append("Missing required framework 'cfr_part_11' in bundle matrix")
        elif not cfr_ok:
            reasons.append("Framework 'cfr_part_11' has compliance GAPs")
        if not eu_present:
            reasons.append("Missing required framework 'eu_ai_act' in bundle matrix")
        elif not eu_ok:
            reasons.append("Framework 'eu_ai_act' has compliance GAPs")
        if not controls_aligned:
            reasons.append(
                f"Controls mapping misalignment; missing clauses: {', '.join(missing_clauses)}"
            )
        if not vault_res.valid:
            reasons.append(f"Local AuditVault invalid: {'; '.join(vault_res.errors)}")
        if not sigs_valid:
            reasons.append(f"Local HITL signatures invalid: {'; '.join(sig_errors)}")

        cross_verified = (
            bool(bundle_ver.valid)
            and cfr_ok
            and eu_ok
            and controls_aligned
            and bool(vault_res.valid)
            and bool(sigs_valid)
        )

        return {
            "cross_verified": cross_verified,
            "bundle_id": bundle_ver.bundle_id,
            "bundle_sha256": bundle_ver.bundle_sha256,
            "bundle_merkle_root": bundle_ver.merkle_root,
            "bundle_verification": bundle_ver_dict,
            "cfr_part_11_present": cfr_present,
            "cfr_part_11_compliant": cfr_ok,
            "eu_ai_act_present": eu_present,
            "eu_ai_act_compliant": eu_ok,
            "controls_mapping_aligned": controls_aligned,
            "missing_mapped_clauses": missing_clauses,
            "vault_valid": bool(vault_res.valid),
            "vault_merkle_root": vault_res.merkle_root,
            "vault_errors": list(vault_res.errors),
            "signatures_valid": bool(sigs_valid),
            "signature_errors": list(sig_errors),
            "reasons": reasons,
            "reason": (
                "; ".join(reasons)
                if reasons
                else "Offline Ed25519 + Cosign + Merkle bundle cross-verified with 21 CFR Part 11, EU AI Act, and local AuditVault."
            ),
        }

    def certify_clinical_compliance(
        self,
        *,
        frameworks: list[str] | tuple[str, ...] | None = None,
        run_eval: bool = False,
        include_tee: bool = False,
        include_html_dossier: bool = True,
    ) -> dict[str, Any]:
        """Certify clinical compliance via STP ComplianceEngine, cross-verify, and log to AuditVault."""
        eff_frameworks = (
            list(frameworks)
            if frameworks is not None
            else ["cfr_part_11", "eu_ai_act", "hipaa_safe_harbor"]
        )
        clinical_evidence = self.build_clinical_compliance_evidence()
        engine = self._stp["ComplianceEngine"](
            self.repo_root,
            ledger=self.ledger,
            action_manager=self.action_manager,
            signer=self.signer,
            cosign_attestor=self.cosign_attestor,
            tee_attestor=self.tee_attestor,
            clinical_evidence=clinical_evidence,
        )
        bundle_obj = engine.certify(
            frameworks=eff_frameworks,
            run_eval=run_eval,
            clinical_evidence=clinical_evidence,
            include_tee=include_tee,
            include_html_dossier=include_html_dossier,
        )
        bundle = bundle_obj.to_dict()
        cross_verification = self.cross_verify_compliance_bundle(bundle)
        self.vault.append_event(
            event_type="CLINICAL_COMPLIANCE_CERTIFIED",
            actor_id="clinical-compliance-auditor",
            actor_role="COMPLIANCE_AUDITOR",
            payload={
                "bundle_id": bundle["bundle_id"],
                "bundle_sha256": bundle["bundle_sha256"],
                "merkle_root": bundle["merkle_root"],
                "frameworks_evaluated": list(bundle["frameworks_evaluated"]),
                "overall_status": bundle["matrix"]["overall_status"],
                "cross_verified": cross_verification["cross_verified"],
                "autonomous_action_executed": False,
            },
        )
        return {
            "bundle": bundle,
            "cross_verification": cross_verification,
        }
