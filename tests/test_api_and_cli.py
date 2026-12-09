"""FastAPI TestClient and CLI end-to-end tests."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from clinical_audit.api import create_app
from clinical_audit.cli import main as cli_main
from clinical_audit.vault import verify_bundle


def test_fastapi_health_and_zero_cdn_ui(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "api.db",
        signing_secret="api-secret",
        export_dir=tmp_path / "exports",
    )
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["vault_valid"] is True

    ui = client.get("/")
    assert ui.status_code == 200
    assert "CLINICAL AUDIT WORKBENCH" in ui.text
    assert "NON-AUTONOMOUS CLINICAL SAFETY BOUNDARY" in ui.text
    # Zero external CDN scripts or stylesheets
    assert "https://" not in ui.text
    assert "http://" not in ui.text


def test_fastapi_full_triage_hitl_sign_verify_and_export_flow(tmp_path: Path) -> None:
    secret = "api-test-signing-secret"
    app = create_app(
        db_path=tmp_path / "api.db",
        signing_secret=secret,
        export_dir=tmp_path / "exports",
    )
    client = TestClient(app)

    # 1. Submit high-acuity chest pain case with synthetic PHI
    triage_res = client.post(
        "/v1/triage",
        json={
            "note": (
                "Pt: Evelyn Mercer, MRN-449102, DOB 11/02/1958, Phone 555-801-4422. "
                "Sudden onset substernal crushing chest pain radiating to left arm with diaphoresis."
            ),
            "vitals": {
                "heart_rate": 112,
                "systolic_bp": 164,
                "diastolic_bp": 98,
                "spo2": 94.0,
                "temp_c": 37.0,
            },
            "deid_mode": "redact",
        },
    )
    assert triage_res.status_code == 200
    body = triage_res.json()
    case_id = body["case"]["case_id"]
    assert body["triage"]["abstained"] is True
    assert body["triage"]["acuity"] == "HIGH"
    assert body["triage"]["autonomous_order_finalized"] is False
    assert "Evelyn Mercer" not in body["sanitized_note"]
    assert "449102" not in body["sanitized_note"]

    # 2. Verify case appears in HITL queue
    q_res = client.get("/v1/queue?status=PENDING&acuity=HIGH")
    assert q_res.status_code == 200
    assert q_res.json()["count"] == 1
    assert q_res.json()["cases"][0]["case_id"] == case_id

    # 3. Sign off case with clinician rationale & 21 CFR Part 11 signature
    sign_res = client.post(
        f"/v1/queue/{case_id}/sign",
        json={
            "decision": "ESCALATED",
            "rationale": "Immediate ED cath-lab activation protocol initiated for suspected ACS.",
            "signer_name": "Dr. Elena Rostova",
            "signer_id": "MD-2048",
            "signer_role": "Attending Physician",
        },
    )
    assert sign_res.status_code == 200
    assert sign_res.json()["case"]["status"] == "ESCALATED"
    assert sign_res.json()["signature"]["signature_hmac"]

    # 4. Verify vault & signatures live via API
    verify_res = client.get("/v1/audit/verify")
    assert verify_res.status_code == 200
    assert verify_res.json()["valid"] is True
    assert verify_res.json()["signatures_valid"] is True
    assert verify_res.json()["vault"]["event_count"] == 3

    # 5. Export 21 CFR Part 11 ZIP bundle & download it
    export_res = client.post("/v1/audit/export", json={"filename": "api_cfr11.zip"})
    assert export_res.status_code == 200
    export_data = export_res.json()
    assert export_data["filename"] == "api_cfr11.zip"

    dl_res = client.get(export_data["download_url"])
    assert dl_res.status_code == 200
    downloaded_zip = tmp_path / "downloaded.zip"
    downloaded_zip.write_bytes(dl_res.content)

    offline_check = verify_bundle(downloaded_zip, signing_secret=secret)
    assert offline_check.valid is True
    assert offline_check.signature_count == 1


def test_fastapi_missing_case_returns_404(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api.db", export_dir=tmp_path / "exports")
    client = TestClient(app)

    assert client.get("/v1/queue/case-does-not-exist").status_code == 404
    sign_res = client.post(
        "/v1/queue/case-does-not-exist/sign",
        json={
            "decision": "APPROVED",
            "rationale": "Clinician rationale of sufficient length.",
            "signer_name": "Dr. Maya Lin",
            "signer_id": "MD-4410",
            "signer_role": "Attending Physician",
        },
    )
    assert sign_res.status_code == 404


def test_cli_demo_verify_vault_and_verify_bundle(tmp_path: Path, capsys) -> None:
    db = tmp_path / "cli_demo.db"
    bundle = tmp_path / "cli_bundle.zip"
    secret = "cli-secret-key"

    rc = cli_main(
        [
            "demo",
            "--db",
            str(db),
            "--bundle",
            str(bundle),
            "--signing-secret",
            secret,
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["demo_status"] == "PASS"
    assert out["cases_processed"] == 5
    assert out["total_phi_redactions"] >= 20
    assert out["vault_verification"]["valid"] is True
    assert out["bundle_verification"]["valid"] is True

    # Verify vault via CLI
    rc_v = cli_main(["verify-vault", "--db", str(db)])
    assert rc_v == 0
    v_out = json.loads(capsys.readouterr().out)
    assert v_out["valid"] is True

    # Verify bundle via CLI
    rc_b = cli_main(["verify-bundle", "--bundle", str(bundle), "--signing-secret", secret])
    assert rc_b == 0
    b_out = json.loads(capsys.readouterr().out)
    assert b_out["valid"] is True
    assert b_out["signatures_verified"] is True
