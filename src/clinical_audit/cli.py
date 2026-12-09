"""Command-line interface for Clinical Audit Workbench."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

import uvicorn

from clinical_audit.api import create_app
from clinical_audit.hitl import ClinicianReviewQueue
from clinical_audit.phi import PHIDeidentifier
from clinical_audit.triage import CalibratedTriageEngine, VitalsInput
from clinical_audit.vault import AuditVault, verify_bundle, verify_vault


def _default_samples_path() -> Path:
    candidates = [
        Path.cwd() / "samples" / "triage_notes.json",
        Path(__file__).resolve().parents[2] / "samples" / "triage_notes.json",
    ]
    for path in candidates:
        if path.exists():
            return path
    raise FileNotFoundError("Could not locate samples/triage_notes.json")


def _cmd_demo(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    bundle_path = Path(args.bundle)
    if db_path.exists():
        db_path.unlink()
    if bundle_path.exists():
        bundle_path.unlink()

    samples_path = Path(args.samples) if args.samples else _default_samples_path()
    dataset = json.loads(samples_path.read_text(encoding="utf-8"))

    signing_secret = args.signing_secret
    vault = AuditVault(db_path)
    queue = ClinicianReviewQueue(db_path, vault=vault, signing_secret=signing_secret)
    deid = PHIDeidentifier()
    engine = CalibratedTriageEngine()

    case_receipts = []
    total_phi_redactions = 0

    for item in dataset["cases"]:
        sanitized, phi_receipt = deid.deidentify(item["raw_note"], mode="redact")
        total_phi_redactions += phi_receipt.total_redactions
        vitals = VitalsInput.from_dict(item.get("vitals"))
        decision = engine.evaluate(sanitized, vitals=vitals)
        case = queue.enqueue_case(
            sanitized_note=sanitized,
            vitals=vitals,
            phi_receipt=phi_receipt,
            triage=decision,
        )

        # Simulate clinician HITL review & 21 CFR Part 11 electronic signature
        if decision.abstained:
            sign_decision = "ESCALATED"
            rationale = (
                f"Clinician confirmed mandatory AI abstention for {item['sample_id']}: "
                "immediate bedside evaluation initiated."
            )
            role = "Attending Physician"
            signer_name = "Dr. Elena Rostova"
            signer_id = "MD-2048"
        else:
            sign_decision = "APPROVED"
            rationale = (
                f"Clinician reviewed de-identified note and vitals for {item['sample_id']}; "
                "draft outpatient disposition approved."
            )
            role = "Triage RN"
            signer_name = "Samir Patel, RN"
            signer_id = "RN-7712"

        updated_case, sig = queue.sign_case(
            case_id=case.case_id,
            decision=sign_decision,  # type: ignore[arg-type]
            rationale=rationale,
            signer_name=signer_name,
            signer_id=signer_id,
            signer_role=role,
        )

        case_receipts.append(
            {
                "sample_id": item["sample_id"],
                "case_id": updated_case.case_id,
                "acuity": decision.acuity,
                "decision_status": decision.decision_status,
                "abstained": decision.abstained,
                "calibrated_confidence": decision.calibrated_confidence,
                "phi_redactions": phi_receipt.total_redactions,
                "hitl_status": updated_case.status,
                "signature_id": sig.signature_id,
            }
        )

    vault_check = verify_vault(db_path)
    export_meta = vault.export_inspection_bundle(
        bundle_path,
        signatures=queue.list_all_signatures(),
    )
    bundle_check = verify_bundle(bundle_path, signing_secret=signing_secret)

    report = {
        "demo_status": "PASS" if (vault_check.valid and bundle_check.valid) else "FAIL",
        "scope_notice": "Synthetic zero-real-PHI demonstration. Not a medical device.",
        "cases_processed": len(case_receipts),
        "total_phi_redactions": total_phi_redactions,
        "cases": case_receipts,
        "vault_verification": vault_check.to_dict(),
        "bundle_export": {
            "bundle_path": export_meta["bundle_path"],
            "bundle_sha256": export_meta["bundle_sha256"],
        },
        "bundle_verification": bundle_check.to_dict(),
    }
    print(json.dumps(report, indent=2))
    return 0 if report["demo_status"] == "PASS" else 1


def _cmd_verify_vault(args: argparse.Namespace) -> int:
    result = verify_vault(args.db)
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.valid else 1


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    result = verify_bundle(args.bundle, signing_secret=args.signing_secret)
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.valid else 1


def _cmd_export_cfr11(args: argparse.Namespace) -> int:
    vault = AuditVault(args.db)
    queue = ClinicianReviewQueue(args.db, vault=vault)
    result = vault.export_inspection_bundle(
        args.out,
        signatures=queue.list_all_signatures(),
    )
    print(json.dumps(result, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    app = create_app(
        db_path=args.db,
        signing_secret=args.signing_secret,
        export_dir=args.export_dir,
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clinical-audit",
        description="Clinical Audit Workbench CLI (HIPAA Safe Harbor, Calibrated Abstention, HITL & 21 CFR Part 11 Vault).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run end-to-end synthetic clinical triage & 21 CFR Part 11 audit demo.")
    p_demo.add_argument("--db", default="demo_output/clinical_audit_demo.db", help="Output SQLite vault path.")
    p_demo.add_argument("--bundle", default="demo_output/cfr11_demo_bundle.zip", help="Output 21 CFR Part 11 ZIP bundle path.")
    p_demo.add_argument("--samples", default=None, help="Path to synthetic triage_notes.json.")
    p_demo.add_argument("--signing-secret", default="clinical-audit-cfr11-dev-signing-key", help="HMAC signing key for electronic signatures.")
    p_demo.set_defaults(func=_cmd_demo)

    p_vv = sub.add_parser("verify-vault", help="Verify SQLite hash chain and Merkle checkpoints.")
    p_vv.add_argument("--db", required=True, help="Path to SQLite vault database.")
    p_vv.set_defaults(func=_cmd_verify_vault)

    p_vb = sub.add_parser("verify-bundle", help="Offline verify an exported 21 CFR Part 11 inspection ZIP bundle.")
    p_vb.add_argument("--bundle", required=True, help="Path to inspection ZIP bundle.")
    p_vb.add_argument("--signing-secret", default=None, help="Optional HMAC secret to verify electronic signature bindings.")
    p_vb.set_defaults(func=_cmd_verify_bundle)

    p_exp = sub.add_parser("export-cfr11", help="Export 21 CFR Part 11 & EU AI Act inspection ZIP bundle.")
    p_exp.add_argument("--db", required=True, help="Path to SQLite vault database.")
    p_exp.add_argument("--out", required=True, help="Destination ZIP file path.")
    p_exp.set_defaults(func=_cmd_export_cfr11)

    p_srv = sub.add_parser("serve", help="Run the FastAPI Clinical Audit Workbench server.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)
    p_srv.add_argument("--db", default="clinical_audit.db")
    p_srv.add_argument("--export-dir", default="exports")
    p_srv.add_argument("--signing-secret", default="clinical-audit-cfr11-dev-signing-key")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
