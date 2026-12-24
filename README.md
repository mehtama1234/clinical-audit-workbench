# Clinical Audit Workbench

[![CI](https://github.com/mehtama1234/clinical-audit-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/mehtama1234/clinical-audit-workbench/actions/workflows/ci.yml)

[Portfolio Hub](https://mehtama1234.github.io/ai-engineering-portfolio/) · [Flagship Showcase](https://mehtama1234.github.io/ai-engineering-portfolio/flagships.html) · [12-Slide Deck](https://mehtama1234.github.io/ai-engineering-portfolio/deck.html) · [1-Page Brief](https://mehtama1234.github.io/ai-engineering-portfolio/one-pager.html) · [Live Production Mesh](https://github.com/mehtama1234/ai-platform-mesh)

Regulated Clinical AI workbench implementing **HIPAA Safe Harbor PHI De-Identification**, **Calibrated Clinical Triage & Mandatory Abstention**, a durable **SQLite Clinician Human-in-the-Loop (HITL) Review Queue** with **21 CFR Part 11 electronic signature manifestations**, and an **immutable SQLite Hash-Chained + Merkle-Root Audit Vault** with **21 CFR Part 11 & EU AI Act** inspection ZIP export and offline tamper verification.

> **Scope & Synthetic-Data Notice**
> This repository is a compliance and clinical-safety engineering reference implementation built exclusively on **100% synthetic clinical scenarios containing zero real Protected Health Information (PHI)**. It is **not** a cleared or approved medical device and must not be used for live patient care. The triage engine enforces a hard **non-autonomous clinical safety boundary**: AI outputs never finalize clinical orders without an authenticated clinician electronic signature.

---

## Architecture

| Module | Responsibility |
| --- | --- |
| `src/clinical_audit/phi.py` | **HIPAA Safe Harbor (45 CFR 164.514(b)(2)) PHI De-Identifier** detecting and redacting or deterministically pseudonymizing MRNs, SSNs, DOBs, phone/fax numbers, email addresses, patient names with clinical context, dates, and ZIP codes (including the 17 restricted 3-digit Safe Harbor ZIP prefixes). Emits `RedactionReceipt` records containing SHA-256 digests and zero raw PHI. |
| `src/clinical_audit/triage.py` | **Calibrated Clinical Triage & Abstention Engine** with temperature-scaled confidence calibration, risk-stratified thresholds (`LOW >= 0.75`, `MODERATE >= 0.85`, `HIGH = mandatory escalation`), red-flag symptom detection, narrative-vs-vitals contradiction checks, and out-of-distribution (OOD) abstention. Always outputs `autonomous_order_finalized = False` and `requires_clinician_signoff = True`. |
| `src/clinical_audit/hitl.py` | **Durable SQLite Clinician HITL Review Queue** (`PENDING -> APPROVED | OVERRIDDEN | ESCALATED`, `ESCALATED -> APPROVED | OVERRIDDEN`) enforcing mandatory clinical rationale capture (>= 10 characters) and 21 CFR Part 11 (§11.50 / §11.70) electronic signature manifestations (signer name, ID, role, UTC timestamp, signature meaning, and HMAC-SHA256 record binding). |
| `src/clinical_audit/vault.py` | **Immutable SQLite Hash-Chained + Merkle-Root Audit Vault** protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers, SHA-256 event chaining from `GENESIS`, binary SHA-256 Merkle checkpoints, single-byte SQLite tamper detection, and 21 CFR Part 11 / EU AI Act inspection ZIP bundle export (`manifest.json`, `audit_trail.json`, `signatures.json`, `controls_mapping.json`) with independent offline verification. |
| `src/clinical_audit/api.py` | **FastAPI Workbench** exposing `POST /v1/triage`, `GET /v1/queue`, `GET /v1/queue/{case_id}`, `POST /v1/queue/{case_id}/sign`, `POST /v1/audit/export`, `GET /v1/audit/export/{filename}`, `GET /v1/audit/verify`, `GET /health`, `GET /` (zero-CDN Clinical HITL & Compliance Workbench UI), and the static review UI mounted at `/ui`. |
| `src/clinical_audit/cli.py` | **CLI (`clinical-audit`)** providing `demo`, `verify-vault`, `verify-bundle`, `export-cfr11`, and `serve`. |

---

## Quick Start

```bash
uv venv
uv pip install -e ".[dev]"

# Run the full test suite
uv run pytest -q

# Run the end-to-end synthetic clinical triage & 21 CFR Part 11 audit demo
uv run clinical-audit demo

# Launch the FastAPI workbench and zero-CDN HITL UI at http://127.0.0.1:8000
uv run clinical-audit serve --host 127.0.0.1 --port 8000
```

### CLI Commands

- `clinical-audit demo [--db PATH] [--bundle PATH]` — Processes `samples/triage_notes.json` end-to-end (PHI redaction -> calibrated triage & abstention -> clinician HITL electronic sign-off -> SQLite vault verification -> 21 CFR Part 11 ZIP bundle export & offline verification).
- `clinical-audit verify-vault --db PATH` — Independently verifies SQLite integrity, sequence monotonicity, SHA-256 hash chain, and Merkle checkpoints.
- `clinical-audit export-cfr11 --db PATH --out BUNDLE.zip` — Exports a 21 CFR Part 11 & EU AI Act inspection ZIP bundle.
- `clinical-audit verify-bundle --bundle BUNDLE.zip [--signing-secret KEY]` — Offline verification of ZIP manifest checksums, hash chain, Merkle root, and electronic signature HMAC bindings.
- `clinical-audit serve [--host 127.0.0.1] [--port 8000] [--db clinical_audit.db]` — Serves the FastAPI API and zero-CDN HITL workbench UI.
- Review UI at `/ui/` (self-hosted fonts, no CDN): a scale model of the pipeline, how it works, evidence with file:line sources, a live clinician queue wired to `GET /v1/queue`, `POST /v1/queue/{case_id}/sign` and `GET /v1/audit/verify`, and a 5-slide deck. Synthetic data only; the escalation-rate KPI is shown as a ghost because no endpoint serves it.

---

## Measured Verification Receipts

### Automated Test Suite (`pytest -q`)

- **Result**: `24 passed` (`100%` pass rate) covering:
  - HIPAA Safe Harbor redaction across all 8 PHI categories, zero-PHI receipt checks, deterministic HMAC pseudonymization, and 17 restricted 3-digit ZIP prefix truncation (`tests/test_phi.py`).
  - Routine draft proposals, high-acuity chest pain & stroke mandatory abstention, narrative-vs-vitals contradiction detection, impossible BP detection, low-confidence abstention, and OOD abstention (`tests/test_triage.py`).
  - Clinician HITL lifecycle transitions, mandatory rationale enforcement, 21 CFR Part 11 electronic signature HMAC binding, SQLite `UPDATE`/`DELETE` immutability triggers, trigger-bypassed single-byte payload tampering, raw SQLite file single-byte flip detection, and offline 21 CFR Part 11 ZIP bundle tamper detection (`tests/test_hitl_and_vault.py`).
  - FastAPI `TestClient` end-to-end workflow, zero-CDN UI verification, and CLI `demo` / `verify-vault` / `verify-bundle` checks (`tests/test_api_and_cli.py`).
  - Review UI at `/ui`: pages served without external assets, workbench page wired to the queue, sign and verify endpoints, and no patient-data patterns in the served pages (`tests/test_guide_ui.py`).

### End-to-End Demo Receipt (`clinical-audit demo`)

Measured against `samples/triage_notes.json` (5 synthetic cases, 30 total PHI redactions):

| Sample ID | Acuity | AI Decision Status | Abstained | Calibrated Confidence | PHI Redactions | Clinician HITL Status |
| --- | --- | --- | --- | --- | --- | --- |
| `SYN-001` | `LOW` | `PROPOSED_PENDING_REVIEW` | `false` | `0.9052` | `8` | `APPROVED` |
| `SYN-002` | `HIGH` | `ABSTAIN_ESCALATE` | `true` | `0.7983` | `7` | `ESCALATED` |
| `SYN-003` | `HIGH` | `ABSTAIN_ESCALATE` | `true` | `0.1760` | `6` | `ESCALATED` |
| `SYN-004` | `MODERATE` | `PROPOSED_PENDING_REVIEW` | `false` | `0.9052` | `6` | `APPROVED` |
| `SYN-005` | `INDETERMINATE` | `ABSTAIN_ESCALATE` | `true` | `0.1279` | `3` | `ESCALATED` |

Cryptographic vault & offline bundle verification output from one measured demo run. Counts and validity reproduce; `head_hash`, `merkle_root` and `bundle_sha256` are specific to that run and change on every run, because events carry UTC timestamps and random IDs:

```json
{
  "demo_status": "PASS",
  "cases_processed": 5,
  "total_phi_redactions": 30,
  "vault_verification": {
    "valid": true,
    "event_count": 15,
    "checkpoint_count": 5,
    "head_hash": "71a7d3bbcdce5a44d189f99e55f3e251e11f9db8c4775e595cffc3d0c7d3e128",
    "merkle_root": "ef0e32258a8f1034da2eba653d415c7dbc47d30e96c04f39c4bcba48f80e51cf",
    "sqlite_integrity": "ok",
    "errors": []
  },
  "bundle_export": {
    "bundle_sha256": "80d63fb2873a9360c67592d700f6d02c25f0fdf2b44f2500a82fbb05c95c62c5"
  },
  "bundle_verification": {
    "valid": true,
    "event_count": 15,
    "signature_count": 5,
    "signatures_verified": true,
    "errors": []
  }
}
```

---

## Docker

```bash
docker build -t clinical-audit-workbench .
docker run -p 8000:8000 clinical-audit-workbench
```
