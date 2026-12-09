"""Tests for Calibrated Clinical Triage & Mandatory Abstention Engine."""

from __future__ import annotations

from clinical_audit.triage import CalibratedTriageEngine, VitalsInput


def test_routine_low_acuity_proposes_draft_requiring_clinician_signoff() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Reports 3 days of mild rhinorrhea, scratchy throat, and dry cough. "
        "Afebrile, normal work of breathing, drinking fluids well.",
        vitals=VitalsInput(
            heart_rate=74,
            systolic_bp=118,
            diastolic_bp=76,
            spo2=99.0,
            temp_c=36.8,
            resp_rate=14,
            age_years=36,
        ),
    )

    assert decision.acuity == "LOW"
    assert decision.abstained is False
    assert decision.decision_status == "PROPOSED_PENDING_REVIEW"
    assert decision.calibrated_confidence >= decision.confidence_threshold
    assert decision.requires_clinician_signoff is True
    assert decision.autonomous_order_finalized is False


def test_high_acuity_chest_pain_forces_abstention_even_with_high_confidence() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Sudden onset substernal crushing chest pain radiating to left arm with diaphoresis.",
        vitals=VitalsInput(heart_rate=112, systolic_bp=164, diastolic_bp=98, spo2=94.0, temp_c=37.0),
        override_confidence=0.99,
    )

    assert decision.acuity == "HIGH"
    assert decision.abstained is True
    assert decision.decision_status == "ABSTAIN_ESCALATE"
    assert "ACUTE_CORONARY_SYNDROME" in decision.red_flags
    assert any("HIGH_ACUITY_RED_FLAG" in r for r in decision.abstention_reasons)
    assert decision.autonomous_order_finalized is False


def test_high_acuity_stroke_signs_force_abstention() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Acute onset facial droop and slurred speech noticed 20 minutes ago by family.",
        vitals=VitalsInput(heart_rate=86, systolic_bp=156, diastolic_bp=92, spo2=97.0),
    )

    assert decision.acuity == "HIGH"
    assert decision.abstained is True
    assert "ACUTE_STROKE_NEURO" in decision.red_flags


def test_conflicting_vitals_and_narrative_force_abstention() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Patient is completely afebrile, normotensive, with stable vitals after mild ankle sprain.",
        vitals=VitalsInput(
            heart_rate=124,
            systolic_bp=84,
            diastolic_bp=52,
            spo2=90.0,
            temp_c=39.2,
            resp_rate=26,
        ),
    )

    assert decision.abstained is True
    assert decision.decision_status == "ABSTAIN_ESCALATE"
    assert len(decision.vital_conflicts) >= 2
    assert any("CONFLICTING_VITALS" in r for r in decision.abstention_reasons)


def test_impossible_blood_pressure_triggers_vital_conflict_abstention() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Mild rhinorrhea and scratchy throat, afebrile, drinking fluids.",
        vitals=VitalsInput(systolic_bp=70, diastolic_bp=110, heart_rate=78, spo2=99.0, temp_c=36.7),
    )

    assert decision.abstained is True
    assert any("IMPOSSIBLE_BP" in c for c in decision.vital_conflicts)


def test_low_confidence_below_threshold_triggers_abstention() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Localized erythema and warmth over right forearm after minor scratch.",
        vitals=VitalsInput(heart_rate=86, systolic_bp=120, diastolic_bp=78, spo2=98.0, temp_c=37.4),
        override_confidence=0.62,
    )

    assert decision.acuity == "MODERATE"
    assert decision.abstained is True
    assert decision.decision_status == "ABSTAIN_ESCALATE"
    assert any("LOW_CONFIDENCE" in r for r in decision.abstention_reasons)


def test_out_of_distribution_non_clinical_input_triggers_abstention() -> None:
    engine = CalibratedTriageEngine()
    decision = engine.evaluate(
        "Billing code inquiry only, no clinical history documented.",
        vitals=VitalsInput(),
    )

    assert decision.abstained is True
    assert decision.decision_status == "ABSTAIN_ESCALATE"
    assert len(decision.ood_signals) >= 1
    assert any("OUT_OF_DISTRIBUTION" in r for r in decision.abstention_reasons)
