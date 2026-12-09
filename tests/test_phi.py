"""Tests for HIPAA Safe Harbor PHI De-Identification Engine."""

from __future__ import annotations

import json

from clinical_audit.phi import PHIDeidentifier


def test_phi_redacts_all_safe_harbor_categories() -> None:
    raw = (
        "Patient: Jordan Alvarez (MRN: 88421903, DOB: 04/18/1989, SSN: 000-12-3456). "
        "Phone: (555) 234-8910, Fax: 555-234-8911, email jordan.alvarez@example.org, "
        "ZIP 02139-4307. Visit date 2026-03-14. Reports mild cough."
    )
    deid = PHIDeidentifier()
    sanitized, receipt = deid.deidentify(raw, mode="redact")

    for secret in (
        "Jordan Alvarez",
        "88421903",
        "04/18/1989",
        "000-12-3456",
        "234-8910",
        "234-8911",
        "jordan.alvarez@example.org",
        "02139-4307",
        "2026-03-14",
    ):
        assert secret not in sanitized, f"Raw PHI leaked into sanitized text: {secret}"

    assert "mild cough" in sanitized
    assert receipt.safe_harbor_compliant is True
    assert receipt.total_redactions >= 8
    for expected_cat in ("PATIENT_NAME", "MRN", "DOB", "SSN", "PHONE_FAX", "EMAIL", "ZIP_CODE", "DATE"):
        assert receipt.entity_counts.get(expected_cat, 0) >= 1

    # Receipt itself must never contain raw PHI
    receipt_json = json.dumps(receipt.to_dict())
    assert "Jordan Alvarez" not in receipt_json
    assert "000-12-3456" not in receipt_json
    assert "jordan.alvarez@example.org" not in receipt_json


def test_phi_pseudonymize_is_deterministic_across_notes() -> None:
    deid = PHIDeidentifier(pseudonym_salt="test-salt-123")
    note1 = "Patient: Evelyn Mercer, MRN: 449102, email evelyn@example.org."
    note2 = "Follow-up for Patient: Evelyn Mercer (MRN: 449102)."

    s1, r1 = deid.deidentify(note1, mode="pseudonymize")
    s2, r2 = deid.deidentify(note2, mode="pseudonymize")

    assert "Evelyn Mercer" not in s1
    assert "449102" not in s1
    assert r1.mode == "pseudonymize"
    assert r2.mode == "pseudonymize"

    name_tok_1 = next(sp.replacement for sp in r1.spans if sp.category == "PATIENT_NAME")
    name_tok_2 = next(sp.replacement for sp in r2.spans if sp.category == "PATIENT_NAME")
    mrn_tok_1 = next(sp.replacement for sp in r1.spans if sp.category == "MRN")
    mrn_tok_2 = next(sp.replacement for sp in r2.spans if sp.category == "MRN")

    assert name_tok_1 == name_tok_2
    assert mrn_tok_1 == mrn_tok_2


def test_phi_safe_harbor_restricted_three_digit_zip_truncation() -> None:
    deid = PHIDeidentifier(safe_harbor_zip_truncation=True)
    # 036 is one of the 17 HIPAA Safe Harbor restricted 3-digit ZIP prefixes
    s_restricted, _ = deid.deidentify("Resides in ZIP 03601.", mode="redact")
    s_standard, _ = deid.deidentify("Resides in ZIP 02139.", mode="redact")

    assert "[ZIP:000XX]" in s_restricted
    assert "03601" not in s_restricted
    assert "[ZIP:021XX]" in s_standard
    assert "02139" not in s_standard


def test_phi_redacts_honorific_patient_names() -> None:
    deid = PHIDeidentifier()
    sanitized, receipt = deid.deidentify(
        "Ms. Clara Henderson presented on March 14, 2026 with mild nasal congestion.",
        mode="redact",
    )
    assert "Clara Henderson" not in sanitized
    assert "March 14, 2026" not in sanitized
    assert receipt.entity_counts.get("PATIENT_NAME") == 1
    assert receipt.entity_counts.get("DATE") == 1
