---
id: concept.clinical_escalation_rate
title: Clinical Triage Escalation Rate
domain: clinical
owner: chief-medical-safety-officer@hospital.local
ossie_model: ossie/clinical_cohort_kpis.yaml
ossie_metric: clinician_escalation_rate_pct
attestation_sha256: 5bfb4e896b5d2308e37bd607e6543e3f13e6545c9ce6b6f2b72cdccc63bb2344
allowed_roles:
  - clinician
  - clinical_lead
  - compliance_officer
forbidden_fields:
  - mrn
  - ssn
  - dob
  - patient_name
  - phone_number
max_staleness_hours: 24
epistemic_class: synthetic
execution_boundary: hitl_signed_action
action_boundary: hitl_signed_action
---

# Clinical Triage Escalation Rate (OKF Institutional Policy)

Tracks mandatory clinician escalation rate on 100% synthetic HIPAA Safe Harbor de-identified triage scenarios. Never finalizes autonomous clinical orders.
