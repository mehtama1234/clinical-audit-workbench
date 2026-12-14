from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from clinical_audit.api import create_app
from clinical_audit.semantic_governance import (
    CONCEPT_ID,
    DEFAULT_OKF_PATH,
    DEFAULT_OSSIE_PATH,
    HIPAA_FORBIDDEN_FIELDS,
    REQUIRED_QUORUM,
    REQUIRED_ROLES,
    ClinicalSemanticGovernance,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_okf_ossie_repo(tmp_path: Path) -> Path:
    dest = tmp_path / "clinical_copy"
    shutil.copytree(REPO_ROOT / "okf", dest / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dest / "ossie")
    return dest


def test_okf_ossie_zero_drift_and_tamper_detection(tmp_path: Path) -> None:
    assert REQUIRED_QUORUM == 2
    assert tuple(REQUIRED_ROLES) == ("clinician", "clinical_lead")
    assert set(HIPAA_FORBIDDEN_FIELDS) >= {"mrn", "ssn", "dob", "patient_name", "phone_number"}

    gov = ClinicalSemanticGovernance(repo_root=REPO_ROOT, vault_db_path=tmp_path / "vault.db")
    try:
        att = gov.verify_okf_attestation()
        assert att["verified"] is True
        assert att["concept_id"] == CONCEPT_ID
        assert att["ossie_model"] == DEFAULT_OSSIE_PATH
        assert att["expected_sha256"] == att["actual_sha256"]
    finally:
        gov.close()

    drifted = _copy_okf_ossie_repo(tmp_path)
    ossie_file = drifted / DEFAULT_OSSIE_PATH
    ossie_file.write_text(ossie_file.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")

    gov_drifted = ClinicalSemanticGovernance(repo_root=drifted, vault_db_path=tmp_path / "vault_drift.db")
    try:
        assert gov_drifted.verify_okf_attestation()["verified"] is False
    finally:
        gov_drifted.close()


def test_hipaa_safe_harbor_cohort_query_blocks_phi_and_measured_label(tmp_path: Path) -> None:
    gov = ClinicalSemanticGovernance(repo_root=REPO_ROOT, vault_db_path=tmp_path / "vault.db")
    try:
        ok_res = gov.query_cohort(
            user_id="clin-1",
            role="clinician",
            org_id="org-clinical",
        )
        assert ok_res.status == "VERIFIED"
        assert ok_res.attestation_verified is True
        assert len(ok_res.rows) >= 1

        # Requesting HIPAA forbidden PHI fields must be denied fail-closed
        for field in ("mrn", "ssn", "dob", "patient_name", "phone_number"):
            phi_res = gov.query_cohort(
                user_id="clin-1",
                role="clinician",
                org_id="org-clinical",
                requested_fields=(field,),
            )
            assert phi_res.status != "VERIFIED"
            assert phi_res.rows == []

        # Requesting "measured" epistemic label on synthetic concept must be denied fail-closed
        ep_res = gov.query_cohort(
            user_id="clin-1",
            role="clinician",
            org_id="org-clinical",
            requested_epistemic_label="measured",
        )
        assert ep_res.status != "VERIFIED"
        assert ep_res.rows == []
    finally:
        gov.close()


def test_21_cfr_part_11_clinician_quorum_shadow_diff_rollback_and_provenance(tmp_path: Path) -> None:
    gov = ClinicalSemanticGovernance(repo_root=REPO_ROOT, vault_db_path=tmp_path / "vault.db")
    try:
        deid = gov.deidentify_and_record(
            "Patient Jane Doe (MRN 123456, SSN 123-45-6789) presented with acute chest pain.",
            case_id="CASE-21CFR-001",
            org_id="org-clinical",
            acuity_level="HIGH",
            escalated=True,
        )
        assert deid.get("case_id") == "CASE-21CFR-001"

        read_res = gov.query_cohort(user_id="clin-1", role="clinician", org_id="org-clinical")
        assert read_res.status == "VERIFIED"

        contract = gov.draft_disposition_contract(
            case_id="CASE-21CFR-001",
            read_receipt_hash=read_res.receipt_hash,
            proposed_disposition="Escalate to attending cardiologist for urgent review",
            proposer_id="clin-1",
            proposer_role="clinician",
            org_id="org-clinical",
        )
        assert contract.required_quorum == 2
        assert set(contract.required_roles) == {"clinician", "clinical_lead"}
        assert contract.shadow_diff is not None
        assert contract.shadow_diff.diff_sha256

        # Short (< 10 char) e-signature meaning must be rejected per 21 CFR Part 11
        with pytest.raises((ValueError, PermissionError)):
            gov.sign_disposition_contract(
                contract.contract_id,
                signer_id="clin-1",
                signer_role="clinician",
                org_id="org-clinical",
                approve=True,
                meaning="ok",
            )

        # 1/2 clinician signature -> still pending; execute must block fail-closed
        c1 = gov.sign_disposition_contract(
            contract.contract_id,
            signer_id="clin-1",
            signer_role="clinician",
            org_id="org-clinical",
            approve=True,
            meaning="Clinician verified de-identified triage escalation findings.",
        )
        assert str(c1.status).endswith("QUORUM_PENDING")
        with pytest.raises(PermissionError, match="BLOCKED_QUORUM"):
            gov.execute_disposition_contract(contract.contract_id, executed_by="lead-1")

        # 2/2 clinical_lead signature -> QUORUM_MET -> execute -> rollback
        c2 = gov.sign_disposition_contract(
            contract.contract_id,
            signer_id="lead-1",
            signer_role="clinical_lead",
            org_id="org-clinical",
            approve=True,
            meaning="Clinical lead reviewed chart and authorized escalation release.",
        )
        assert str(c2.status).endswith("QUORUM_MET")

        executed = gov.execute_disposition_contract(contract.contract_id, executed_by="lead-1")
        assert str(executed.status).endswith("EXECUTED")
        assert executed.rollback_token

        rolled = gov.rollback_disposition_contract(
            contract.contract_id,
            rollback_token=executed.rollback_token,
            actor_id="lead-1",
            actor_role="executive",
            reason="Attending recalled escalation after repeat ECG.",
        )
        assert str(rolled.status).endswith("ROLLED_BACK")
        assert rolled.rollback_verified is True

        bundle = gov.export_provenance_bundle()
        prov = bundle.get("provenance")
        assert isinstance(prov, dict)
        assert "ed25519" in prov
        assert "cosign" in prov
        assert prov["cosign"].get("mode", "simulator") == "simulator"

        ok, reason = gov.verify_provenance_bundle(bundle)
        assert ok is True, reason

        tampered = copy.deepcopy(bundle)
        tampered["merkle_root"] = "c" * 64
        ok_bad, _ = gov.verify_provenance_bundle(tampered)
        assert ok_bad is False
    finally:
        gov.close()


def test_fastapi_governance_cohort_query_and_quorum_export_endpoints(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_audit.db")
    client = TestClient(app)

    # 1. Valid cohort query
    q_ok = client.post(
        "/v1/governance/cohort-query",
        json={"user_id": "clin-1", "role": "clinician", "org_id": "org-clinical"},
    )
    assert q_ok.status_code == 200
    assert q_ok.json()["status"] == "VERIFIED"

    # 2. PHI exfiltration attempt blocked
    q_phi = client.post(
        "/v1/governance/cohort-query",
        json={
            "user_id": "clin-1",
            "role": "clinician",
            "org_id": "org-clinical",
            "requested_fields": ["mrn", "ssn"],
        },
    )
    assert q_phi.status_code in (200, 400, 403)
    if q_phi.status_code == 200:
        assert q_phi.json()["status"] != "VERIFIED"
        assert q_phi.json().get("rows", []) == []

    # 3. Mislabeling synthetic data as measured blocked
    q_meas = client.post(
        "/v1/governance/cohort-query",
        json={
            "user_id": "clin-1",
            "role": "clinician",
            "org_id": "org-clinical",
            "requested_epistemic_label": "measured",
        },
    )
    assert q_meas.status_code in (200, 400, 403)
    if q_meas.status_code == 200:
        assert q_meas.json()["status"] != "VERIFIED"

    # 4. Quorum export endpoint with 2/2 signatures + offline verification
    qe = client.post(
        "/v1/governance/quorum-export",
        json={
            "case_id": "API-CASE-001",
            "org_id": "org-clinical",
            "execute": True,
            "rollback": False,
            "signatures": [
                {
                    "signer_id": "clin-1",
                    "signer_role": "clinician",
                    "approve": True,
                    "meaning": "Clinician reviewed cohort escalation and approved release.",
                },
                {
                    "signer_id": "lead-1",
                    "signer_role": "clinical_lead",
                    "approve": True,
                    "meaning": "Clinical lead co-signed under 21 CFR Part 11 quorum.",
                },
            ],
        },
    )
    assert qe.status_code == 200
    qe_body = qe.json()
    assert qe_body.get("verified") is True or qe_body.get("bundle_verified") is True
    bundle = qe_body.get("bundle") or qe_body.get("provenance_bundle")
    assert isinstance(bundle, dict)
    assert "provenance" in bundle
