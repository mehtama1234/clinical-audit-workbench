from __future__ import annotations

import copy
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from clinical_audit.api import create_app
from clinical_audit.phi import PHIDeidentifier
from clinical_audit.semantic_governance import ClinicalSemanticGovernance
from clinical_audit.triage import CalibratedTriageEngine, VitalsInput

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_build_clinical_compliance_evidence_empty_and_populated(tmp_path: Path) -> None:
    db_path = tmp_path / "vault_ev.db"
    gov = ClinicalSemanticGovernance(repo_root=REPO_ROOT, vault_db_path=db_path)
    try:
        empty_ev = gov.build_clinical_compliance_evidence()
        assert empty_ev["vault_valid"] is True
        assert empty_ev["signatures_valid"] is True
        assert empty_ev["case_count"] == 0
        assert empty_ev["safe_harbor_compliant"] is True
        assert empty_ev["non_autonomous_enforced"] is True
        assert len(empty_ev["vault_sha256"]) == 64

        # Populate a case + HITL signature via ClinicianReviewQueue
        deid = PHIDeidentifier()
        sanitized, phi_receipt = deid.deidentify(
            "Patient: Jordan Alvarez (MRN: 88421903, SSN: 000-12-3456). Mild rhinorrhea, afebrile.",
            mode="redact",
        )
        vitals = VitalsInput(heart_rate=74, systolic_bp=118, diastolic_bp=76, spo2=99.0, temp_c=36.8)
        triage = CalibratedTriageEngine().evaluate(sanitized, vitals=vitals)
        case = gov.queue.enqueue_case(
            sanitized_note=sanitized,
            vitals=vitals,
            phi_receipt=phi_receipt,
            triage=triage,
        )
        gov.queue.sign_case(
            case_id=case.case_id,
            decision="APPROVED",
            rationale="Clinician reviewed Safe Harbor de-identified triage draft and approved.",
            signer_name="Dr. Maya Lin",
            signer_id="MD-4410",
            signer_role="Attending Physician",
        )

        pop_ev = gov.build_clinical_compliance_evidence()
        assert pop_ev["vault_valid"] is True
        assert pop_ev["signatures_valid"] is True
        assert pop_ev["case_count"] == 1
        assert len(pop_ev["signatures"]) == 1
        assert pop_ev["safe_harbor_compliant"] is True
        assert pop_ev["non_autonomous_enforced"] is True
        assert pop_ev["vault_sha256"] != empty_ev["vault_sha256"]
    finally:
        gov.close()


def test_certify_and_cross_verify_compliance_bundle_edge_cases(tmp_path: Path) -> None:
    db_path = tmp_path / "vault_cv.db"
    gov = ClinicalSemanticGovernance(repo_root=REPO_ROOT, vault_db_path=db_path)
    try:
        # Certify with default frameworks ["cfr_part_11", "eu_ai_act", "hipaa_safe_harbor"]
        cert_out = gov.certify_clinical_compliance(include_tee=True)
        bundle = cert_out["bundle"]
        cv = cert_out["cross_verification"]

        assert set(bundle["frameworks_evaluated"]) == {
            "cfr_part_11",
            "eu_ai_act",
            "hipaa_safe_harbor",
        }
        assert cv["cross_verified"] is True
        assert cv["cfr_part_11_present"] is True
        assert cv["cfr_part_11_compliant"] is True
        assert cv["eu_ai_act_present"] is True
        assert cv["eu_ai_act_compliant"] is True
        assert cv["controls_mapping_aligned"] is True
        assert cv["vault_valid"] is True
        assert cv["signatures_valid"] is True
        assert gov.vault.verify().valid is True

        # 1. Missing eu_ai_act framework -> cross_verified=False
        only_cfr = gov.certify_clinical_compliance(frameworks=["cfr_part_11"])
        assert only_cfr["cross_verification"]["cross_verified"] is False
        assert only_cfr["cross_verification"]["eu_ai_act_present"] is False

        # 2. Missing cfr_part_11 framework -> cross_verified=False
        only_eu = gov.certify_clinical_compliance(frameworks=["eu_ai_act"])
        assert only_eu["cross_verification"]["cross_verified"] is False
        assert only_eu["cross_verification"]["cfr_part_11_present"] is False

        # 3. GAP in cfr_part_11 or eu_ai_act -> cross_verified=False
        gap_cfr = copy.deepcopy(bundle)
        gap_cfr["matrix"]["frameworks"]["cfr_part_11"]["gap_count"] = 1
        gap_cfr["matrix"]["frameworks"]["cfr_part_11"]["status"] = "GAPS_DETECTED"
        cv_gap = gov.cross_verify_compliance_bundle(gap_cfr)
        assert cv_gap["cross_verified"] is False
        assert cv_gap["cfr_part_11_compliant"] is False

        # 4. Tampered bundle (bundle_sha256 / merkle_root) -> cross_verified=False
        tampered = copy.deepcopy(bundle)
        tampered["merkle_root"] = "f" * 64
        cv_tamp = gov.cross_verify_compliance_bundle(tampered)
        assert cv_tamp["cross_verified"] is False
        assert cv_tamp["bundle_verification"]["valid"] is False

        # 5. Tampered local AuditVault -> cross_verified=False (vault_valid=False)
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("DROP TRIGGER prevent_audit_events_update")
            row = conn.execute("SELECT payload_json FROM audit_events WHERE seq = 1").fetchone()
            assert row is not None
            conn.execute(
                "UPDATE audit_events SET payload_json = ? WHERE seq = 1",
                (row[0] + " ",),
            )
            conn.commit()
        finally:
            conn.close()

        cv_vault_bad = gov.cross_verify_compliance_bundle(bundle)
        assert cv_vault_bad["vault_valid"] is False
        assert cv_vault_bad["cross_verified"] is False
    finally:
        gov.close()


def test_http_governance_compliance_certify_and_verify_bundle(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_comp.db")
    client = TestClient(app)

    # 1. Default certify endpoint
    r_cert = client.post("/v1/governance/compliance/certify", json={})
    assert r_cert.status_code == 200
    body = r_cert.json()
    assert body["cross_verification"]["cross_verified"] is True
    bundle = body["bundle"]
    assert bundle["schema"] == "semantic-trust-plane.compliance-bundle.v1"

    # 2. Invalid framework -> HTTP 400
    r_bad_fw = client.post(
        "/v1/governance/compliance/certify",
        json={"frameworks": ["nonexistent_framework"]},
    )
    assert r_bad_fw.status_code == 400

    # 3. Verify-bundle endpoint (wrapped {"bundle": ...} and raw bundle)
    r_ver = client.post(
        "/v1/governance/compliance/verify-bundle",
        json={"bundle": bundle},
    )
    assert r_ver.status_code == 200
    assert r_ver.json()["cross_verified"] is True

    r_ver_raw = client.post("/v1/governance/compliance/verify-bundle", json=bundle)
    assert r_ver_raw.status_code == 200
    assert r_ver_raw.json()["cross_verified"] is True

    # 4. Tampered bundle returns cross_verified=False
    tampered = copy.deepcopy(bundle)
    tampered["provenance"]["ed25519"]["signature_b64"] = "AAAA"
    r_ver_bad = client.post(
        "/v1/governance/compliance/verify-bundle",
        json={"bundle": tampered},
    )
    assert r_ver_bad.status_code == 200
    assert r_ver_bad.json()["cross_verified"] is False

    # 5. Missing/malformed bundle -> HTTP 400
    r_missing = client.post("/v1/governance/compliance/verify-bundle", json={"foo": "bar"})
    assert r_missing.status_code == 400

    r_malformed = client.post(
        "/v1/governance/compliance/verify-bundle",
        json={"bundle": {"schema": "bad-schema"}},
    )
    assert r_malformed.status_code == 400
