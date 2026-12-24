"""drawing-set review UI served at /ui/: self-hosted, synthetic-only, wired to the live API."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from clinical_audit.api import create_app

PAGES = ["index.html", "how.html", "evidence.html", "app.html", "deck.html", "404.html"]


def _client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(db_path=tmp_path / "ui.db", export_dir=tmp_path / "exports"))


def test_guide_ui_pages_are_served_without_external_assets(tmp_path: Path) -> None:
    client = _client(tmp_path)
    for page in PAGES:
        res = client.get(f"/ui/{page}")
        assert res.status_code == 200, page
        assert "prototype · v2" in res.text
        # Zero external scripts, stylesheets or fonts
        assert not re.search(r'(src|href)="(https?:)?//', res.text), page
    assert client.get("/ui/").status_code == 200
    for asset in ["cw.js", "cw.css", "live.js", "kit/guide-kit.js", "kit/site.css", "fonts/fraunces-latin-400-normal.woff2"]:
        assert client.get(f"/ui/{asset}").status_code == 200, asset


def test_guide_workbench_page_is_wired_to_live_api(tmp_path: Path) -> None:
    client = _client(tmp_path)
    app_page = client.get("/ui/app.html").text
    assert '<script src="live.js"></script>' in app_page
    js = client.get("/ui/cw.js").text
    for endpoint in ["/v1/queue", "/sign", "/v1/audit/verify"]:
        assert endpoint in js
    # The original zero-CDN workbench at / is unchanged
    assert "NON-AUTONOMOUS CLINICAL SAFETY BOUNDARY" in client.get("/").text


def test_guide_ui_carries_no_patient_data_markers(tmp_path: Path) -> None:
    client = _client(tmp_path)
    text = "".join(client.get(f"/ui/{p}").text for p in PAGES)
    # Only synthetic case IDs appear; no SSN-, MRN- or phone-shaped strings
    assert not re.search(r"\b\d{3}-\d{2}-\d{4}\b", text)
    assert not re.search(r"\bMRN[:# ]*\d", text)
    assert not re.search(r"\(\d{3}\)\s?\d{3}-\d{4}", text)
    assert "synthetic" in text.lower()
