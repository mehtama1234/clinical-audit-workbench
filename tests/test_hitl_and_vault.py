"""Tests for Clinician HITL Queue, Electronic Signatures, SQLite Tamper Detection & 21 CFR Part 11 Bundles."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from clinical_audit.hitl import ClinicianReviewQueue
from clinical_audit.phi import PHIDeidentifier
from clinical_audit.triage import CalibratedTriageEngine, VitalsInput
from clinical_audit.vault import AuditVault, verify_bundle, verify_vault


def _enqueue_sample_case(
    queue: ClinicianReviewQueue,
    raw_note: str,
    vitals: VitalsInput | None = None,
):
    deid = PHIDeidentifier()
    engine = CalibratedTriageEngine()
    sanitized, receipt = deid.deidentify(raw_note, mode="redact")
    v = vitals or VitalsInput(heart_rate=74, systolic_bp=118, diastolic_bp=76, spo2=99.0, temp_c=36.8)
    decision = engine.evaluate(sanitized, vitals=v)
    return queue.enqueue_case(
        sanitized_note=sanitized,
        vitals=v,
        phi_receipt=receipt,
        triage=decision,
    )


def test_hitl_queue_lifecycle_and_cfr11_signature_binding(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    vault = AuditVault(db)
    queue = ClinicianReviewQueue(db, vault=vault, signing_secret="unit-test-secret")

    case = _enqueue_sample_case(
        queue,
        "Patient: Jordan Alvarez, MRN: 88421903, SSN: 000-12-3456. Mild rhinorrhea and dry cough, afebrile.",
    )
    assert case.status == "PENDING"
    assert "Jordan Alvarez" not in case.sanitized_note
    assert "000-12-3456" not in case.sanitized_note

    # Transition PENDING -> ESCALATED -> OVERRIDDEN
    esc_case, sig1 = queue.sign_case(
        case_id=case.case_id,
        decision="ESCALATED",
        rationale="Escalating to attending physician to verify persistent night cough duration.",
        signer_name="Samir Patel, RN",
        signer_id="RN-7712",
        signer_role="Triage RN",
    )
    assert esc_case.status == "ESCALATED"
    assert sig1.signer_name == "Samir Patel, RN"
    assert sig1.signature_meaning

    final_case, sig2 = queue.sign_case(
        case_id=case.case_id,
        decision="OVERRIDDEN",
        rationale="Attending override: ordering in-person pulmonary exam instead of telehealth.",
        signer_name="Dr. Elena Rostova",
        signer_id="MD-2048",
        signer_role="Attending Physician",
        clinician_disposition="Same-day in-person clinic evaluation.",
    )
    assert final_case.status == "OVERRIDDEN"
    assert len(final_case.signatures) == 2
    assert sig2.signature_hmac != sig1.signature_hmac

    sigs_ok, sig_errors = queue.verify_all_signatures()
    assert sigs_ok is True
    assert sig_errors == []

    v_res = verify_vault(db)
    assert v_res.valid is True
    assert v_res.event_count == 4  # PHI + triage + 2 sign-offs
    assert v_res.checkpoint_count == 2


def test_hitl_rejects_missing_rationale_and_invalid_transitions(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    queue = ClinicianReviewQueue(db, signing_secret="unit-test-secret")
    case = _enqueue_sample_case(queue, "Mild rhinorrhea and scratchy throat, afebrile, drinking fluids.")

    with pytest.raises(ValueError, match="at least 10 characters"):
        queue.sign_case(
            case_id=case.case_id,
            decision="APPROVED",
            rationale="ok",
            signer_name="Dr. Maya Lin",
            signer_id="MD-4410",
            signer_role="Attending Physician",
        )

    queue.sign_case(
        case_id=case.case_id,
        decision="APPROVED",
        rationale="Reviewed note and stable vitals; telehealth follow-up appropriate.",
        signer_name="Dr. Maya Lin",
        signer_id="MD-4410",
        signer_role="Attending Physician",
    )

    with pytest.raises(ValueError, match="Invalid state transition"):
        queue.sign_case(
            case_id=case.case_id,
            decision="OVERRIDDEN",
            rationale="Attempting illegal transition after terminal approval.",
            signer_name="Dr. Maya Lin",
            signer_id="MD-4410",
            signer_role="Attending Physician",
        )


def test_sqlite_immutability_triggers_block_update_and_delete(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    vault = AuditVault(db)
    vault.append_event(
        event_type="TEST_EVENT",
        actor_id="sys",
        actor_role="SYSTEM",
        payload={"value": 1},
    )

    conn = sqlite3.connect(str(db))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_events SET actor_id = 'attacker' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_events WHERE seq = 1")
    finally:
        conn.close()


def test_sqlite_single_byte_payload_tamper_detection(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    vault = AuditVault(db)
    vault.append_event(
        event_type="TRIAGE_PROPOSAL_QUEUED",
        actor_id="triage-engine",
        actor_role="AI",
        case_id="case-1",
        payload={"acuity": "LOW", "abstained": False},
    )
    vault.append_event(
        event_type="CLINICIAN_SIGN_OFF_APPROVED",
        actor_id="MD-1",
        actor_role="Attending",
        case_id="case-1",
        payload={"decision": "APPROVED"},
    )
    vault.create_checkpoint()
    assert verify_vault(db).valid is True

    # Simulate an attacker with raw DB privileges dropping triggers and changing 1 character
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        row = conn.execute("SELECT payload_json FROM audit_events WHERE seq = 1").fetchone()
        tampered_payload = row[0].replace("LOW", "LOX")
        conn.execute("UPDATE audit_events SET payload_json = ? WHERE seq = 1", (tampered_payload,))
        conn.commit()
    finally:
        conn.close()

    result = verify_vault(db)
    assert result.valid is False
    assert any("Tampered event detected at seq=1" in e for e in result.errors)


def test_sqlite_raw_file_single_byte_flip_detection(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    vault = AuditVault(db)
    vault.append_event(
        event_type="CLINICAL_RECORD_MARKER",
        actor_id="marker-actor",
        actor_role="SYSTEM",
        payload={"marker": "UNIQUE_SINGLE_BYTE_TARGET_STRING"},
    )
    vault.create_checkpoint()
    assert verify_vault(db).valid is True

    # Flip exactly 1 byte directly in the SQLite file on disk
    raw = bytearray(db.read_bytes())
    needle = b"UNIQUE_SINGLE_BYTE_TARGET_STRING"
    idx = raw.find(needle)
    assert idx != -1
    raw[idx] ^= 0x01
    db.write_bytes(bytes(raw))

    result = verify_vault(db)
    assert result.valid is False
    assert len(result.errors) >= 1


def test_cfr11_zip_bundle_export_and_offline_tamper_verification(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    bundle = tmp_path / "cfr11_bundle.zip"
    secret = "cfr11-test-key"

    vault = AuditVault(db)
    queue = ClinicianReviewQueue(db, vault=vault, signing_secret=secret)
    case = _enqueue_sample_case(
        queue,
        "Patient: Priya Nair, MRN: 6109283. Localized erythema and warmth over right forearm.",
        vitals=VitalsInput(heart_rate=88, systolic_bp=122, diastolic_bp=78, spo2=98.0, temp_c=37.5),
    )
    queue.sign_case(
        case_id=case.case_id,
        decision="APPROVED",
        rationale="Clinician confirmed localized cellulitis requiring same-day clinic review.",
        signer_name="Dr. Maya Lin",
        signer_id="MD-4410",
        signer_role="Attending Physician",
    )

    export_info = vault.export_inspection_bundle(
        bundle,
        signatures=queue.list_all_signatures(),
    )
    assert Path(export_info["bundle_path"]).exists()

    verified = verify_bundle(bundle, signing_secret=secret)
    assert verified.valid is True
    assert verified.event_count == 3
    assert verified.signature_count == 1
    assert verified.signatures_verified is True

    # Wrong signing secret must fail electronic signature verification
    wrong_secret = verify_bundle(bundle, signing_secret="wrong-secret")
    assert wrong_secret.valid is False
    assert wrong_secret.signatures_verified is False

    # Tamper 1 byte in audit_trail.json inside a copied ZIP bundle
    tampered_zip = tmp_path / "tampered_bundle.zip"
    with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
        for name in zin.namelist():
            data = zin.read(name)
            if name == "audit_trail.json":
                events = json.loads(data.decode("utf-8"))
                events[0]["actor_id"] = "tampered-actor"
                data = json.dumps(events, indent=2, sort_keys=True).encode("utf-8")
            zout.writestr(name, data)

    tampered_res = verify_bundle(tampered_zip, signing_secret=secret)
    assert tampered_res.valid is False
    assert any("Manifest checksum mismatch" in e for e in tampered_res.errors)
