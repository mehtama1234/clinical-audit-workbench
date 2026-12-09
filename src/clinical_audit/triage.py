"""Calibrated Clinical Triage & Mandatory Abstention Engine.

Enforces risk-stratified confidence thresholds, high-acuity red-flag escalation,
vital-sign vs. narrative contradiction checks, and out-of-distribution abstention.

Safety boundary: This engine NEVER finalizes clinical orders autonomously. Every
output either abstains/escalates immediately to a clinician or produces a draft
proposal requiring clinician HITL sign-off.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Literal

AcuityLevel = Literal["LOW", "MODERATE", "HIGH", "INDETERMINATE"]
DecisionStatus = Literal["PROPOSED_PENDING_REVIEW", "ABSTAIN_ESCALATE"]

CONFIDENCE_THRESHOLDS: dict[str, float] = {
    "LOW": 0.75,
    "MODERATE": 0.85,
    "HIGH": 1.00,  # Mandatory clinician escalation regardless of model score
    "INDETERMINATE": 1.00,
}

_RED_FLAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ACUTE_CORONARY_SYNDROME",
        re.compile(
            r"\b(?:crushing\s+chest\s+pain|substernal\s+chest\s+pain|"
            r"chest\s+pain\b.*\b(?:radiat|diaphores|sweat|left\s+arm|jaw)|"
            r"stemi|acute\s+coronary)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "ACUTE_STROKE_NEURO",
        re.compile(
            r"\b(?:facial\s+droop|slurred\s+speech|aphasia|hemiparesis|"
            r"sudden\s+unilateral\s+weakness|acute\s+stroke|focal\s+neurologic)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AIRWAY_RESPIRATORY_DISTRESS",
        re.compile(
            r"\b(?:stridor|anaphylaxis|airway\s+compromise|severe\s+dyspnea|"
            r"cyanosis|unable\s+to\s+speak\s+in\s+full\s+sentences)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "HEMORRHAGE_SHOCK_SEPSIS",
        re.compile(
            r"\b(?:uncontrolled\s+bleeding|massive\s+hemorrhage|septic\s+shock|"
            r"altered\s+mental\s+status|unresponsive)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ACUTE_SELF_HARM_RISK",
        re.compile(
            r"\b(?:active\s+suicidal\s+ideation|suicide\s+attempt|intent\s+to\s+harm\s+self)\b",
            re.IGNORECASE,
        ),
    ),
)

_MODERATE_SYMPTOM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:cellulitis|erythema|warmth|abscess|purulent)\b", re.IGNORECASE),
    re.compile(r"\b(?:moderate\s+pain|persistent\s+vomiting|dehydration|wheezing)\b", re.IGNORECASE),
    re.compile(r"\b(?:urinary\s+frequency|dysuria|flank\s+pain|migraine)\b", re.IGNORECASE),
)

_LOW_ACUITY_SYMPTOM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:rhinorrhea|runny\s+nose|scratchy\s+throat|mild\s+cough|dry\s+cough)\b", re.IGNORECASE),
    re.compile(r"\b(?:mild\s+sprain|minor\s+abrasion|seasonal\s+allergies|nasal\s+congestion)\b", re.IGNORECASE),
    re.compile(r"\b(?:afebrile|normal\s+work\s+of\s+breathing|drinking\s+fluids|tolerating\s+oral)\b", re.IGNORECASE),
)

_CLINICAL_DOMAIN_TERMS: re.Pattern[str] = re.compile(
    r"\b(?:pain|fever|afebrile|cough|throat|breath|dyspnea|nausea|vomit|rash|"
    r"erythema|swelling|tenderness|headache|dizziness|chest|abdomen|vitals|"
    r"blood\s+pressure|heart\s+rate|spo2|temperature|symptom|history|patient|"
    r"sprain|injury|infection|wound|bleeding|weakness|chills|rhinorrhea)\b",
    re.IGNORECASE,
)


@dataclass
class VitalsInput:
    """Structured patient vital signs (all fields optional)."""

    heart_rate: int | None = None
    systolic_bp: int | None = None
    diastolic_bp: int | None = None
    spo2: float | None = None
    temp_c: float | None = None
    resp_rate: int | None = None
    age_years: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, data: dict[str, object] | None) -> "VitalsInput":
        if not data:
            return cls()
        return cls(
            heart_rate=int(data["heart_rate"]) if data.get("heart_rate") is not None else None,
            systolic_bp=int(data["systolic_bp"]) if data.get("systolic_bp") is not None else None,
            diastolic_bp=int(data["diastolic_bp"]) if data.get("diastolic_bp") is not None else None,
            spo2=float(data["spo2"]) if data.get("spo2") is not None else None,
            temp_c=float(data["temp_c"]) if data.get("temp_c") is not None else None,
            resp_rate=int(data["resp_rate"]) if data.get("resp_rate") is not None else None,
            age_years=int(data["age_years"]) if data.get("age_years") is not None else None,
        )


@dataclass
class TriageDecision:
    """Calibrated clinical triage output with explicit non-autonomous boundary."""

    acuity: AcuityLevel
    decision_status: DecisionStatus
    abstained: bool
    calibrated_confidence: float
    confidence_threshold: float
    recommended_disposition: str
    abstention_reasons: list[str] = field(default_factory=list)
    red_flags: list[str] = field(default_factory=list)
    vital_conflicts: list[str] = field(default_factory=list)
    ood_signals: list[str] = field(default_factory=list)
    requires_clinician_signoff: bool = True
    autonomous_order_finalized: bool = False
    safety_boundary_notice: str = (
        "Non-autonomous clinical decision support: clinician review and electronic "
        "signature are mandatory before any clinical order is finalized."
    )

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class CalibratedTriageEngine:
    """Risk-stratified clinical triage engine with temperature-scaled calibration."""

    def __init__(self, *, calibration_temperature: float = 1.25) -> None:
        if calibration_temperature <= 0:
            raise ValueError("calibration_temperature must be positive")
        self._temperature = calibration_temperature

    def _temperature_scale(self, raw_logit: float) -> float:
        scaled = raw_logit / self._temperature
        prob = 1.0 / (1.0 + math.exp(-scaled))
        return round(min(max(prob, 0.01), 0.99), 4)

    def _detect_red_flags(self, text: str, vitals: VitalsInput) -> list[str]:
        flags: list[str] = []
        for name, pattern in _RED_FLAG_PATTERNS:
            if pattern.search(text):
                flags.append(name)

        if vitals.spo2 is not None and vitals.spo2 < 92.0:
            flags.append(f"HYPOXEMIA_SPO2_{vitals.spo2:.1f}")
        if vitals.systolic_bp is not None and vitals.systolic_bp < 90:
            flags.append(f"HYPOTENSION_SBP_{vitals.systolic_bp}")
        if vitals.systolic_bp is not None and vitals.systolic_bp >= 180:
            flags.append(f"HYPERTENSIVE_CRISIS_SBP_{vitals.systolic_bp}")
        if vitals.heart_rate is not None and (vitals.heart_rate >= 130 or vitals.heart_rate <= 45):
            flags.append(f"CRITICAL_HEART_RATE_{vitals.heart_rate}")
        if vitals.resp_rate is not None and (vitals.resp_rate >= 28 or vitals.resp_rate <= 8):
            flags.append(f"CRITICAL_RESP_RATE_{vitals.resp_rate}")
        if vitals.temp_c is not None and (vitals.temp_c >= 39.5 or vitals.temp_c <= 35.0):
            flags.append(f"CRITICAL_TEMPERATURE_{vitals.temp_c:.1f}C")

        return flags

    def _detect_vital_conflicts(self, text: str, vitals: VitalsInput) -> list[str]:
        conflicts: list[str] = []
        lower = text.lower()

        # Impossible physiological relationships
        if (
            vitals.systolic_bp is not None
            and vitals.diastolic_bp is not None
            and vitals.diastolic_bp >= vitals.systolic_bp
        ):
            conflicts.append(
                f"IMPOSSIBLE_BP_DBP_{vitals.diastolic_bp}_GE_SBP_{vitals.systolic_bp}"
            )

        # Narrative vs measured vitals contradictions
        if "afebrile" in lower and vitals.temp_c is not None and vitals.temp_c >= 38.0:
            conflicts.append(f"NARRATIVE_AFEBRILE_VS_TEMP_{vitals.temp_c:.1f}C")

        if "normotensive" in lower and vitals.systolic_bp is not None and (
            vitals.systolic_bp < 90 or vitals.systolic_bp >= 160
        ):
            conflicts.append(f"NARRATIVE_NORMOTENSIVE_VS_SBP_{vitals.systolic_bp}")

        if (
            "stable vitals" in lower or "vitals stable" in lower
        ) and (
            (vitals.heart_rate is not None and vitals.heart_rate >= 115)
            or (vitals.systolic_bp is not None and vitals.systolic_bp < 90)
            or (vitals.spo2 is not None and vitals.spo2 < 93.0)
            or (vitals.temp_c is not None and vitals.temp_c >= 38.5)
        ):
            conflicts.append("NARRATIVE_STABLE_VITALS_VS_ABNORMAL_MEASUREMENTS")

        if (
            "normal work of breathing" in lower or "no shortness of breath" in lower
        ) and (
            (vitals.spo2 is not None and vitals.spo2 < 92.0)
            or (vitals.resp_rate is not None and vitals.resp_rate >= 26)
        ):
            conflicts.append("NARRATIVE_NORMAL_RESP_VS_HYPOXIA_OR_TACHYPNEA")

        return conflicts

    def _detect_ood(self, text: str, vitals: VitalsInput) -> list[str]:
        signals: list[str] = []
        cleaned = re.sub(r"\[[A-Z_]+_REDACTED\]|<[A-Z_]+_[0-9A-F]+>", " ", text).strip()
        words = re.findall(r"[A-Za-z]{2,}", cleaned)
        clinical_hits = _CLINICAL_DOMAIN_TERMS.findall(cleaned)

        if len(words) < 8:
            signals.append("INSUFFICIENT_CLINICAL_NOTE_LENGTH")
        if len(clinical_hits) < 2:
            signals.append("NON_CLINICAL_OR_LOW_SIGNAL_CONTENT")

        # Out-of-bounds sensor artifacts
        if vitals.spo2 is not None and (vitals.spo2 > 100.0 or vitals.spo2 < 50.0):
            signals.append(f"OOD_SPO2_VALUE_{vitals.spo2}")
        if vitals.heart_rate is not None and (vitals.heart_rate > 250 or vitals.heart_rate < 20):
            signals.append(f"OOD_HEART_RATE_{vitals.heart_rate}")
        if vitals.temp_c is not None and (vitals.temp_c > 43.0 or vitals.temp_c < 28.0):
            signals.append(f"OOD_TEMPERATURE_{vitals.temp_c}")

        return signals

    def evaluate(
        self,
        sanitized_note: str,
        *,
        vitals: VitalsInput | None = None,
        override_confidence: float | None = None,
    ) -> TriageDecision:
        """Evaluate a de-identified clinical note and vitals with calibrated abstention."""
        vitals = vitals or VitalsInput()
        red_flags = self._detect_red_flags(sanitized_note, vitals)
        vital_conflicts = self._detect_vital_conflicts(sanitized_note, vitals)
        ood_signals = self._detect_ood(sanitized_note, vitals)

        mod_hits = sum(1 for p in _MODERATE_SYMPTOM_PATTERNS if p.search(sanitized_note))
        low_hits = sum(1 for p in _LOW_ACUITY_SYMPTOM_PATTERNS if p.search(sanitized_note))
        vitals_count = len(vitals.to_dict())

        # Determine acuity tier
        if red_flags:
            acuity: AcuityLevel = "HIGH"
        elif ood_signals and mod_hits == 0 and low_hits == 0:
            acuity = "INDETERMINATE"
        elif mod_hits > 0 or (vitals.temp_c is not None and vitals.temp_c >= 38.0):
            acuity = "MODERATE"
        elif low_hits > 0:
            acuity = "LOW"
        else:
            acuity = "INDETERMINATE"

        # Compute calibrated confidence
        if override_confidence is not None:
            calibrated_confidence = round(min(max(override_confidence, 0.01), 0.99), 4)
        else:
            evidence_score = 0.4 + 0.55 * (low_hits + mod_hits) + 0.22 * min(vitals_count, 6)
            if ood_signals:
                evidence_score -= 1.6 * len(ood_signals)
            if vital_conflicts:
                evidence_score -= 1.4 * len(vital_conflicts)
            if acuity == "INDETERMINATE":
                evidence_score -= 1.2
            calibrated_confidence = self._temperature_scale(evidence_score)

        threshold = CONFIDENCE_THRESHOLDS[acuity]
        abstention_reasons: list[str] = []

        if red_flags:
            abstention_reasons.append(f"HIGH_ACUITY_RED_FLAG: {', '.join(red_flags)}")
        if vital_conflicts:
            abstention_reasons.append(f"CONFLICTING_VITALS: {', '.join(vital_conflicts)}")
        if ood_signals:
            abstention_reasons.append(f"OUT_OF_DISTRIBUTION: {', '.join(ood_signals)}")
        if calibrated_confidence < threshold and acuity in ("LOW", "MODERATE"):
            abstention_reasons.append(
                f"LOW_CONFIDENCE: calibrated {calibrated_confidence:.3f} < threshold {threshold:.2f} for {acuity} acuity"
            )
        elif acuity == "INDETERMINATE" and not ood_signals:
            abstention_reasons.append("INDETERMINATE_ACUITY: insufficient structured clinical evidence")

        abstained = len(abstention_reasons) > 0
        decision_status: DecisionStatus = (
            "ABSTAIN_ESCALATE" if abstained else "PROPOSED_PENDING_REVIEW"
        )

        if abstained:
            if red_flags:
                disposition = (
                    "MANDATORY IMMEDIATE CLINICIAN ESCALATION: High-acuity red flag detected. "
                    "AI abstained from triage recommendation."
                )
            else:
                disposition = (
                    "MANDATORY CLINICIAN REVIEW: AI abstained due to safety/calibration trigger. "
                    "Manual clinical evaluation required."
                )
        elif acuity == "MODERATE":
            disposition = (
                "DRAFT PROPOSAL (PENDING CLINICIAN SIGN-OFF): Urgent outpatient / same-day "
                "clinical evaluation recommended."
            )
        else:
            disposition = (
                "DRAFT PROPOSAL (PENDING CLINICIAN SIGN-OFF): Routine outpatient / "
                "telehealth follow-up with return precautions."
            )

        return TriageDecision(
            acuity=acuity,
            decision_status=decision_status,
            abstained=abstained,
            calibrated_confidence=calibrated_confidence,
            confidence_threshold=threshold,
            recommended_disposition=disposition,
            abstention_reasons=abstention_reasons,
            red_flags=red_flags,
            vital_conflicts=vital_conflicts,
            ood_signals=ood_signals,
            requires_clinician_signoff=True,
            autonomous_order_finalized=False,
        )
