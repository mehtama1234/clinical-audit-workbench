"""FastAPI Clinical HITL & 21 CFR Part 11 Compliance Workbench API + Zero-CDN UI."""

from __future__ import annotations

from dataclasses import asdict
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from clinical_audit.hitl import ClinicianReviewQueue
from clinical_audit.phi import DeidMode, PHIDeidentifier
from clinical_audit.triage import CalibratedTriageEngine, VitalsInput
from clinical_audit.vault import AuditVault


class VitalsPayload(BaseModel):
    heart_rate: int | None = None
    systolic_bp: int | None = None
    diastolic_bp: int | None = None
    spo2: float | None = None
    temp_c: float | None = None
    resp_rate: int | None = None
    age_years: int | None = None


class TriageRequest(BaseModel):
    note: str = Field(..., min_length=1, description="Raw clinical triage note (de-identified before inference and storage).")
    vitals: VitalsPayload = Field(default_factory=VitalsPayload)
    deid_mode: DeidMode = "redact"
    override_confidence: float | None = Field(default=None, ge=0.01, le=0.99)


class SignCaseRequest(BaseModel):
    decision: Literal["APPROVED", "OVERRIDDEN", "ESCALATED"]
    rationale: str = Field(..., min_length=10, description="Mandatory clinical rationale.")
    signer_name: str = Field(..., min_length=2)
    signer_id: str = Field(..., min_length=2)
    signer_role: str = Field(..., min_length=2)
    clinician_disposition: str | None = None
    signature_meaning: str | None = None


class ExportRequest(BaseModel):
    filename: str | None = None


class GovernanceCohortQueryRequest(BaseModel):
    user_id: str = "clinician-1"
    role: str = "clinician"
    org_id: str = "org-clinical"
    group_by: list[str] = Field(default_factory=lambda: ["acuity_level"])
    filters: dict[str, str] = Field(default_factory=dict)
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None
    allow_cross_org: bool = False


class GovernanceSignatureItem(BaseModel):
    signer_id: str
    signer_role: str
    org_id: str = "org-clinical"
    approve: bool = True
    meaning: str


class GovernanceQuorumExportRequest(BaseModel):
    case_id: str = "CLIN-CASE-001"
    org_id: str = "org-clinical"
    proposer_id: str = "clinician-1"
    proposer_role: str = "clinician"
    proposed_disposition: str = "Escalate to attending clinician for review"
    rationale: str = "21 CFR Part 11 clinician quorum verification before disposition release."
    required_quorum: int = 2
    required_roles: list[str] = Field(default_factory=lambda: ["clinician", "clinical_lead"])
    signatures: list[GovernanceSignatureItem] = Field(default_factory=list)
    execute: bool = True
    rollback: bool = False
    rollback_reason: str = "Post-release clinical audit rollback"
    include_tee: bool = False


class GovernanceComplianceCertifyRequest(BaseModel):
    frameworks: list[str] | None = None
    run_eval: bool = False
    include_tee: bool = False


_GUIDE_UI_DIR = Path(__file__).resolve().parent / "ui"


_WORKBENCH_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Clinical Audit Workbench — HITL &amp; 21 CFR Part 11 Desk</title>
<style>
  :root {
    --bg: #0c1117;
    --panel: #141b24;
    --panel-alt: #1a2330;
    --border: #283546;
    --text: #e6edf3;
    --muted: #8b9bb0;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.45;
  }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 14px 24px;
    border-bottom: 1px solid var(--border);
    background: #0f151d;
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .brand-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--ok);
    box-shadow: 0 0 10px var(--ok);
  }
  .brand h1 {
    margin: 0;
    font-size: 16px;
    font-weight: 600;
    letter-spacing: 0.02em;
  }
  .brand span {
    font-size: 12px;
    color: var(--muted);
    font-family: var(--mono);
  }
  .notice {
    background: rgba(245, 158, 11, 0.1);
    border-bottom: 1px solid rgba(245, 158, 11, 0.35);
    color: #fcd34d;
    font-size: 12px;
    padding: 8px 24px;
    font-family: var(--mono);
  }
  .grid {
    display: grid;
    grid-template-columns: 420px 1fr;
    gap: 18px;
    padding: 18px 24px 32px;
    max-width: 1520px;
    margin: 0 auto;
  }
  @media (max-width: 1024px) {
    .grid { grid-template-columns: 1fr; }
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 18px;
  }
  .card h2 {
    margin: 0 0 12px;
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  label {
    display: block;
    font-size: 12px;
    color: var(--muted);
    margin: 8px 0 4px;
  }
  textarea, input, select {
    width: 100%;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text);
    padding: 8px 10px;
    font-family: var(--sans);
    font-size: 13px;
  }
  textarea { min-height: 108px; resize: vertical; font-family: var(--mono); font-size: 12px; }
  .vitals-row {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
  }
  .btn-row {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 12px;
  }
  button {
    cursor: pointer;
    border: 1px solid var(--border);
    background: var(--panel-alt);
    color: var(--text);
    padding: 7px 12px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 600;
  }
  button.primary {
    background: #0284c7;
    border-color: #0ea5e9;
    color: #fff;
  }
  button.ok {
    background: #15803d;
    border-color: #22c55e;
    color: #fff;
  }
  button.warn {
    background: #b45309;
    border-color: #f59e0b;
    color: #fff;
  }
  button.danger {
    background: #b91c1c;
    border-color: #ef4444;
    color: #fff;
  }
  button:hover { opacity: 0.92; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-family: var(--mono);
    font-weight: 600;
    border: 1px solid var(--border);
  }
  .b-high { background: rgba(239,68,68,0.16); color: #fca5a5; border-color: rgba(239,68,68,0.45); }
  .b-mod { background: rgba(245,158,11,0.16); color: #fcd34d; border-color: rgba(245,158,11,0.45); }
  .b-low { background: rgba(34,197,94,0.16); color: #86efac; border-color: rgba(34,197,94,0.45); }
  .b-ind { background: rgba(148,163,184,0.16); color: #cbd5e1; border-color: rgba(148,163,184,0.45); }
  .b-abstain { background: rgba(239,68,68,0.22); color: #fecaca; border-color: #ef4444; }
  .mono { font-family: var(--mono); font-size: 12px; word-break: break-all; }
  .case-item {
    border: 1px solid var(--border);
    background: var(--panel-alt);
    border-radius: 6px;
    padding: 12px;
    margin-bottom: 10px;
  }
  .case-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }
  .note-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-family: var(--mono);
    font-size: 12px;
    margin: 8px 0;
    white-space: pre-wrap;
  }
  .kv {
    display: grid;
    grid-template-columns: 140px 1fr;
    gap: 4px 10px;
    font-size: 12px;
    margin: 6px 0;
  }
  .kv div:nth-child(odd) { color: var(--muted); }
  .sig-box {
    margin-top: 10px;
    padding-top: 10px;
    border-top: 1px dashed var(--border);
  }
  .status-bar {
    display: flex;
    gap: 12px;
    align-items: center;
    font-family: var(--mono);
    font-size: 12px;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="brand-dot" id="vaultDot"></div>
    <div>
      <h1>CLINICAL AUDIT WORKBENCH</h1>
      <span>PHI Safe Harbor &middot; Calibrated Abstention &middot; Clinician HITL &middot; 21 CFR Part 11 Vault</span>
    </div>
  </div>
  <div class="status-bar">
    <span id="vaultSummary">Vault: checking...</span>
    <button onclick="verifyVault()">Verify Vault</button>
    <button class="primary" onclick="exportBundle()">Export 21 CFR Part 11 ZIP</button>
  </div>
</header>
<div class="notice">
  NON-AUTONOMOUS CLINICAL SAFETY BOUNDARY: Synthetic-data compliance workbench. AI never finalizes clinical orders without an authenticated clinician electronic signature. Not a medical device.
</div>

<main class="grid">
  <section>
    <div class="card">
      <h2>Triage Intake (Pre-Storage PHI Redaction)</h2>
      <div class="btn-row" style="margin-top:0; margin-bottom:8px;">
        <button onclick="loadPreset('routine')">Preset: Routine URI</button>
        <button onclick="loadPreset('redflag')">Preset: Chest Pain Red Flag</button>
        <button onclick="loadPreset('conflict')">Preset: Conflicting Vitals</button>
      </div>
      <label for="note">Raw Synthetic Clinical Note (PHI will be redacted before inference &amp; persistence)</label>
      <textarea id="note"></textarea>
      <div class="vitals-row">
        <div><label>HR (bpm)</label><input id="hr" type="number" /></div>
        <div><label>SBP (mmHg)</label><input id="sbp" type="number" /></div>
        <div><label>DBP (mmHg)</label><input id="dbp" type="number" /></div>
        <div><label>SpO2 (%)</label><input id="spo2" type="number" step="0.1" /></div>
        <div><label>Temp (&deg;C)</label><input id="temp" type="number" step="0.1" /></div>
        <div><label>RR (/min)</label><input id="rr" type="number" /></div>
      </div>
      <label for="deidMode">HIPAA Safe Harbor Mode</label>
      <select id="deidMode">
        <option value="redact">Redact ([CATEGORY_REDACTED])</option>
        <option value="pseudonymize">Pseudonymize (Deterministic Salted HMAC Tokens)</option>
      </select>
      <div class="btn-row">
        <button class="primary" onclick="submitTriage()">De-Identify &amp; Run Calibrated Triage</button>
      </div>
      <div id="triageFeedback" class="mono" style="margin-top:10px; color:var(--accent);"></div>
    </div>

    <div class="card">
      <h2>Audit Vault Integrity &amp; Merkle Root</h2>
      <div id="vaultDetails" class="kv"></div>
      <div id="exportFeedback" class="mono" style="margin-top:10px; color:var(--ok);"></div>
    </div>
  </section>

  <section>
    <div class="card">
      <h2>
        <span>Clinician HITL Review Queue</span>
        <button onclick="refreshQueue()">Refresh Queue</button>
      </h2>
      <div id="queueList">Loading queue...</div>
    </div>
  </section>
</main>

<script>
const PRESETS = {
  routine: {
    note: "Patient: Jordan Alvarez (MRN: 88421903, DOB: 04/18/1989, SSN: 000-12-3456). Contact: (555) 234-8910, email jordan.alvarez@example.org, ZIP 02139-4307. Visit date 2026-03-14. Reports 3 days of mild rhinorrhea, scratchy throat, and occasional dry cough. Afebrile, normal work of breathing, drinking fluids well.",
    hr: 74, sbp: 118, dbp: 76, spo2: 99.0, temp: 36.8, rr: 14
  },
  redflag: {
    note: "Pt: Evelyn Mercer, MRN-449102, DOB 11/02/1958, Phone 555-801-4422, ZIP 03601. Seen on 03/15/2026. Sudden onset substernal crushing chest pain radiating to left arm with diaphoresis and nausea starting 40 minutes ago.",
    hr: 112, sbp: 164, dbp: 98, spo2: 94.0, temp: 37.0, rr: 24
  },
  conflict: {
    note: "Patient Name: Marcus Vance, MRN: 7731209, DOB: 1974-07-22, email m.vance@example.net, ZIP 94107. Narrative states patient is completely afebrile, normotensive, and resting comfortably with stable vitals after mild ankle sprain.",
    hr: 124, sbp: 84, dbp: 52, spo2: 90.0, temp: 39.2, rr: 26
  }
};

function loadPreset(key) {
  const p = PRESETS[key];
  document.getElementById("note").value = p.note;
  document.getElementById("hr").value = p.hr;
  document.getElementById("sbp").value = p.sbp;
  document.getElementById("dbp").value = p.dbp;
  document.getElementById("spo2").value = p.spo2;
  document.getElementById("temp").value = p.temp;
  document.getElementById("rr").value = p.rr;
}

function numVal(id) {
  const v = document.getElementById(id).value;
  return v === "" ? null : Number(v);
}

async function submitTriage() {
  const fb = document.getElementById("triageFeedback");
  fb.textContent = "Running HIPAA Safe Harbor redaction & calibrated triage...";
  const payload = {
    note: document.getElementById("note").value,
    deid_mode: document.getElementById("deidMode").value,
    vitals: {
      heart_rate: numVal("hr"),
      systolic_bp: numVal("sbp"),
      diastolic_bp: numVal("dbp"),
      spo2: numVal("spo2"),
      temp_c: numVal("temp"),
      resp_rate: numVal("rr")
    }
  };
  const res = await fetch("/v1/triage", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  if (!res.ok) {
    fb.textContent = "Error: " + JSON.stringify(data);
    return;
  }
  fb.textContent = `Queued ${data.case.case_id} | Redactions: ${data.phi_receipt.total_redactions} | Status: ${data.triage.decision_status} (conf=${data.triage.calibrated_confidence})`;
  await refreshQueue();
  await verifyVault();
}

function acuityBadge(acuity) {
  const cls = acuity === "HIGH" ? "b-high" : acuity === "MODERATE" ? "b-mod" : acuity === "LOW" ? "b-low" : "b-ind";
  return `<span class="badge ${cls}">${acuity}</span>`;
}

async function refreshQueue() {
  const res = await fetch("/v1/queue");
  const data = await res.json();
  const el = document.getElementById("queueList");
  if (!data.cases.length) {
    el.innerHTML = `<div class="mono" style="color:var(--muted)">No cases in HITL queue yet. Submit a synthetic clinical note on the left.</div>`;
    return;
  }
  el.innerHTML = data.cases.map(c => {
    const t = c.triage;
    const canSign = c.status === "PENDING" || c.status === "ESCALATED";
    const abstainHtml = t.abstained
      ? `<span class="badge b-abstain">ABSTAIN &amp; ESCALATE</span>`
      : `<span class="badge b-low">DRAFT PROPOSAL</span>`;
    const reasonsHtml = (t.abstention_reasons && t.abstention_reasons.length)
      ? `<div class="mono" style="color:#fca5a5; margin-top:4px;">Triggers: ${t.abstention_reasons.join(" | ")}</div>`
      : "";
    const sigsHtml = (c.signatures && c.signatures.length)
      ? c.signatures.map(s => `
        <div class="sig-box mono" style="color:#86efac;">
          SIGNED [${s.decision}] by ${s.signer_name} (${s.signer_role}, ${s.signer_id}) @ ${s.signed_at_utc}<br/>
          Meaning: ${s.signature_meaning}<br/>
          Rationale: ${s.rationale}<br/>
          HMAC: ${s.signature_hmac.slice(0, 28)}...
        </div>`).join("")
      : "";
    const signForm = canSign ? `
      <div class="sig-box">
        <div class="vitals-row">
          <input id="sname-${c.case_id}" placeholder="Signer Name" value="Dr. Maya Lin" />
          <input id="sid-${c.case_id}" placeholder="Signer ID" value="MD-4410" />
          <input id="srole-${c.case_id}" placeholder="Role" value="Attending Physician" />
        </div>
        <input id="srat-${c.case_id}" style="margin-top:8px;" placeholder="Mandatory clinical rationale (min 10 chars)..." />
        <div class="btn-row">
          <button class="ok" onclick="signCase('${c.case_id}', 'APPROVED')">Sign: APPROVE</button>
          <button class="warn" onclick="signCase('${c.case_id}', 'OVERRIDDEN')">Sign: OVERRIDE</button>
          <button class="danger" onclick="signCase('${c.case_id}', 'ESCALATED')">Sign: ESCALATE</button>
        </div>
      </div>` : "";

    return `
      <div class="case-item">
        <div class="case-head">
          <strong class="mono">${c.case_id}</strong>
          <div>
            ${acuityBadge(t.acuity)}
            ${abstainHtml}
            <span class="badge">${c.status}</span>
          </div>
        </div>
        <div class="mono" style="color:var(--muted);">
          Conf: ${t.calibrated_confidence} (threshold ${t.confidence_threshold}) &middot; PHI Redactions: ${c.phi_receipt.total_redactions} &middot; Autonomous Order Finalized: ${t.autonomous_order_finalized}
        </div>
        ${reasonsHtml}
        <div class="note-box">${c.sanitized_note}</div>
        <div class="mono" style="color:var(--accent);">${t.recommended_disposition}</div>
        ${sigsHtml}
        ${signForm}
      </div>`;
  }).join("");
}

async function signCase(caseId, decision) {
  const rationale = document.getElementById(`srat-${caseId}`).value;
  const signer_name = document.getElementById(`sname-${caseId}`).value;
  const signer_id = document.getElementById(`sid-${caseId}`).value;
  const signer_role = document.getElementById(`srole-${caseId}`).value;
  const res = await fetch(`/v1/queue/${caseId}/sign`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ decision, rationale, signer_name, signer_id, signer_role })
  });
  const data = await res.json();
  if (!res.ok) {
    alert("Sign-off failed: " + (data.detail || JSON.stringify(data)));
    return;
  }
  await refreshQueue();
  await verifyVault();
}

async function verifyVault() {
  const res = await fetch("/v1/audit/verify");
  const data = await res.json();
  const dot = document.getElementById("vaultDot");
  const ok = data.valid;
  dot.style.background = ok ? "var(--ok)" : "var(--danger)";
  dot.style.boxShadow = ok ? "0 0 10px var(--ok)" : "0 0 10px var(--danger)";
  document.getElementById("vaultSummary").textContent =
    `Vault: ${ok ? "VERIFIED" : "TAMPER DETECTED"} (${data.vault.event_count} events)`;
  document.getElementById("vaultDetails").innerHTML = `
    <div>Overall Status</div><div class="mono" style="color:${ok ? 'var(--ok)' : 'var(--danger)'}">${ok ? 'VALID' : 'INVALID'}</div>
    <div>SQLite Integrity</div><div class="mono">${data.vault.sqlite_integrity}</div>
    <div>Audit Events</div><div class="mono">${data.vault.event_count}</div>
    <div>Checkpoints</div><div class="mono">${data.vault.checkpoint_count}</div>
    <div>Signatures Valid</div><div class="mono">${data.signatures_valid}</div>
    <div>Head Hash</div><div class="mono">${data.vault.head_hash}</div>
    <div>Merkle Root</div><div class="mono">${data.vault.merkle_root}</div>
  `;
}

async function exportBundle() {
  const fb = document.getElementById("exportFeedback");
  fb.textContent = "Exporting 21 CFR Part 11 & EU AI Act inspection ZIP...";
  const res = await fetch("/v1/audit/export", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({})
  });
  const data = await res.json();
  if (!res.ok) {
    fb.textContent = "Export failed: " + JSON.stringify(data);
    return;
  }
  fb.innerHTML = `Bundle ready: ${data.filename} (SHA-256: ${data.bundle_sha256.slice(0, 20)}...) &mdash; <a href="${data.download_url}" style="color:var(--accent)">Download ZIP</a>`;
}

loadPreset("redflag");
refreshQueue();
verifyVault();
</script>
</body>
</html>
"""


def create_app(
    *,
    db_path: str | Path | None = None,
    signing_secret: str | None = None,
    export_dir: str | Path | None = None,
) -> FastAPI:
    """Create and configure the Clinical Audit Workbench FastAPI application."""
    resolved_db = Path(
        db_path or os.environ.get("CLINICAL_AUDIT_DB", "clinical_audit.db")
    )
    resolved_secret = signing_secret or os.environ.get(
        "CLINICAL_AUDIT_SIGNING_SECRET", "clinical-audit-cfr11-dev-signing-key"
    )
    resolved_export_dir = Path(
        export_dir or os.environ.get("CLINICAL_AUDIT_EXPORT_DIR", "exports")
    )

    vault = AuditVault(resolved_db)
    queue = ClinicianReviewQueue(
        resolved_db,
        vault=vault,
        signing_secret=resolved_secret,
    )
    deidentifier = PHIDeidentifier()
    triage_engine = CalibratedTriageEngine()

    app = FastAPI(
        title="Clinical Audit Workbench",
        version="0.1.0",
        description=(
            "HIPAA Safe Harbor PHI De-Identification, Calibrated Clinical Triage & "
            "Abstention, Clinician HITL Queue, and 21 CFR Part 11 / EU AI Act Audit Vault."
        ),
    )
    app.state.vault = vault
    app.state.queue = queue
    app.state.export_dir = resolved_export_dir

    @app.get("/health")
    def health() -> dict[str, Any]:
        v = vault.verify()
        return {
            "status": "ok" if v.valid else "degraded",
            "vault_valid": v.valid,
            "event_count": v.event_count,
            "merkle_root": v.merkle_root,
        }

    @app.get("/", response_class=HTMLResponse)
    def workbench_ui() -> HTMLResponse:
        return HTMLResponse(content=_WORKBENCH_HTML)

    # drawing-set review UI: static pages whose workbench screen calls the
    # /v1/queue, /v1/queue/{case_id}/sign and /v1/audit/verify endpoints above.
    if _GUIDE_UI_DIR.is_dir():
        app.mount("/ui", StaticFiles(directory=_GUIDE_UI_DIR, html=True), name="guide-ui")

    @app.post("/v1/triage")
    def run_triage(req: TriageRequest) -> dict[str, Any]:
        sanitized_note, phi_receipt = deidentifier.deidentify(
            req.note, mode=req.deid_mode
        )
        vitals = VitalsInput.from_dict(req.vitals.model_dump())
        triage = triage_engine.evaluate(
            sanitized_note,
            vitals=vitals,
            override_confidence=req.override_confidence,
        )
        case = queue.enqueue_case(
            sanitized_note=sanitized_note,
            vitals=vitals,
            phi_receipt=phi_receipt,
            triage=triage,
        )
        return {
            "case": case.to_dict(),
            "sanitized_note": sanitized_note,
            "phi_receipt": phi_receipt.to_dict(),
            "triage": triage.to_dict(),
        }

    @app.get("/v1/queue")
    def list_queue(
        status: str | None = Query(default=None),
        acuity: str | None = Query(default=None),
    ) -> dict[str, Any]:
        cases = queue.list_cases(status=status, acuity=acuity)
        return {
            "count": len(cases),
            "cases": [c.to_dict() for c in cases],
        }

    @app.get("/v1/queue/{case_id}")
    def get_queue_case(case_id: str) -> dict[str, Any]:
        case = queue.get_case(case_id)
        if case is None:
            raise HTTPException(status_code=404, detail=f"Case not found: {case_id}")
        return case.to_dict()

    @app.post("/v1/queue/{case_id}/sign")
    def sign_queue_case(case_id: str, req: SignCaseRequest) -> dict[str, Any]:
        try:
            updated_case, signature = queue.sign_case(
                case_id=case_id,
                decision=req.decision,
                rationale=req.rationale,
                signer_name=req.signer_name,
                signer_id=req.signer_id,
                signer_role=req.signer_role,
                clinician_disposition=req.clinician_disposition,
                signature_meaning=req.signature_meaning,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "case": updated_case.to_dict(),
            "signature": signature.to_dict(),
        }

    @app.post("/v1/audit/export")
    def export_audit_bundle(req: ExportRequest | None = None) -> dict[str, Any]:
        resolved_export_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        raw_name = (req.filename if req and req.filename else f"cfr11_inspection_{stamp}.zip")
        safe_name = Path(raw_name).name
        if not safe_name.endswith(".zip"):
            safe_name += ".zip"
        out_path = resolved_export_dir / safe_name

        try:
            result = vault.export_inspection_bundle(
                out_path,
                signatures=queue.list_all_signatures(),
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        return {
            "filename": safe_name,
            "download_url": f"/v1/audit/export/{safe_name}",
            **result,
        }

    @app.get("/v1/audit/export/{filename}")
    def download_audit_bundle(filename: str) -> FileResponse:
        safe_name = Path(filename).name
        target = resolved_export_dir / safe_name
        if not target.exists():
            raise HTTPException(status_code=404, detail="Inspection bundle not found")
        return FileResponse(
            path=target,
            media_type="application/zip",
            filename=safe_name,
        )

    @app.get("/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        vault_result = vault.verify()
        sigs_valid, sig_errors = queue.verify_all_signatures()
        return {
            "valid": vault_result.valid and sigs_valid,
            "vault": vault_result.to_dict(),
            "signatures_valid": sigs_valid,
            "signature_errors": sig_errors,
        }

    def _get_governance() -> Any:
        gov = getattr(app.state, "semantic_governance", None)
        if gov is None:
            from clinical_audit.semantic_governance import ClinicalSemanticGovernance

            repo_root = Path(__file__).resolve().parents[2]
            gov = ClinicalSemanticGovernance(
                repo_root=repo_root,
                vault=vault,
                queue=queue,
                deidentifier=deidentifier,
                signing_secret=resolved_secret,
            )
            app.state.semantic_governance = gov
        return gov

    @app.post("/v1/governance/cohort-query")
    def governance_cohort_query(req: GovernanceCohortQueryRequest) -> dict[str, Any]:
        gov = _get_governance()
        decision = gov.query_cohort(
            user_id=req.user_id,
            role=req.role,
            org_id=req.org_id,
            group_by=req.group_by,
            filters=req.filters,
            requested_fields=req.requested_fields,
            requested_epistemic_label=req.requested_epistemic_label,
            allow_cross_org=req.allow_cross_org,
        )
        return asdict(decision)

    @app.post("/v1/governance/quorum-export")
    def governance_quorum_export(req: GovernanceQuorumExportRequest) -> dict[str, Any]:
        gov = _get_governance()
        decision = gov.query_cohort(
            user_id=req.proposer_id,
            role=req.proposer_role,
            org_id=req.org_id,
        )
        if decision.status != "VERIFIED":
            raise HTTPException(
                status_code=409,
                detail=decision.abstention_or_denial_reason or f"Cohort query status={decision.status}",
            )

        try:
            contract = gov.draft_disposition_contract(
                case_id=req.case_id,
                read_receipt_hash=decision.receipt_hash,
                proposed_disposition=req.proposed_disposition,
                proposer_id=req.proposer_id,
                proposer_role=req.proposer_role,
                org_id=req.org_id,
                required_quorum=req.required_quorum,
                required_roles=tuple(req.required_roles),
                rationale=req.rationale,
            )
            for sig in req.signatures:
                contract = gov.sign_disposition_contract(
                    contract.contract_id,
                    signer_id=sig.signer_id,
                    signer_role=sig.signer_role,
                    org_id=sig.org_id,
                    approve=sig.approve,
                    meaning=sig.meaning,
                )
            if req.execute:
                exec_actor = req.signatures[-1].signer_id if req.signatures else req.proposer_id
                contract = gov.execute_disposition_contract(
                    contract.contract_id,
                    executed_by=exec_actor,
                )
                if req.rollback and contract.rollback_token:
                    contract = gov.rollback_disposition_contract(
                        contract.contract_id,
                        rollback_token=contract.rollback_token,
                        actor_id=req.proposer_id,
                        actor_role="executive",
                        reason=req.rollback_reason,
                    )
        except ValueError as exc:
            msg = str(exc)
            code = 422 if "at least 10" in msg else 400
            raise HTTPException(status_code=code, detail=msg) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        bundle = gov.export_provenance_bundle(include_tee=req.include_tee)
        verified, verify_msg = gov.verify_provenance_bundle(bundle)
        return {
            "attestation": gov.verify_okf_attestation(),
            "contract": contract.to_dict(),
            "bundle": bundle,
            "bundle_verified": verified,
            "bundle_verification_message": verify_msg,
        }

    @app.post("/v1/governance/compliance/certify")
    def governance_compliance_certify(
        req: GovernanceComplianceCertifyRequest | None = None,
    ) -> dict[str, Any]:
        gov = _get_governance()
        payload = req or GovernanceComplianceCertifyRequest()
        try:
            return gov.certify_clinical_compliance(
                frameworks=payload.frameworks,
                run_eval=payload.run_eval,
                include_tee=payload.include_tee,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/governance/compliance/verify-bundle")
    def governance_compliance_verify_bundle(
        payload: Any = Body(...),
    ) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object.")
        if "bundle" in payload:
            bundle = payload["bundle"]
            if not isinstance(bundle, dict):
                raise HTTPException(status_code=400, detail="Field 'bundle' must be a JSON object.")
        else:
            if not any(k in payload for k in ("schema", "bundle_id", "matrix")):
                raise HTTPException(status_code=400, detail="Missing 'bundle' in request body.")
            bundle = payload

        gov = _get_governance()
        try:
            result = gov.cross_verify_compliance_bundle(bundle)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if result.get("bundle_verification", {}).get("status") == "MALFORMED":
            raise HTTPException(
                status_code=400,
                detail=result.get("reason") or "Malformed compliance bundle.",
            )
        return result

    return app


app = create_app()
