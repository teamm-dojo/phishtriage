"""Security and safety guardrail tests for Module 11 Risk Scoring."""

from __future__ import annotations

import builtins
import socket
import subprocess
from pathlib import Path

from app import create_app
from app.scoring import RiskScoringEngine

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"
SCORING_JS = Path(__file__).resolve().parents[1] / "app" / "static" / "js" / "scoring.js"
CASES_JS = Path(__file__).resolve().parents[1] / "app" / "static" / "js" / "cases.js"


def test_scoring_offline_zero_network_zero_subprocess_zero_disk_writes(tmp_path: Path, monkeypatch):
    def _forbid_net(*args, **kwargs):
        raise AssertionError("Outbound network call attempted during Module 11 risk scoring!")

    def _forbid_exec(*args, **kwargs):
        raise AssertionError("Subprocess execution attempted during Module 11 risk scoring!")

    monkeypatch.setattr(socket, "create_connection", _forbid_net)
    monkeypatch.setattr(socket.socket, "connect", _forbid_net)
    monkeypatch.setattr(subprocess, "Popen", _forbid_exec)
    monkeypatch.setattr(subprocess, "run", _forbid_exec)

    real_open = builtins.open

    def _forbid_write(file, mode="r", *args, **kwargs):
        if any(flag in str(mode) for flag in ("w", "a", "x", "+")):
            if "logs" not in str(file):
                raise AssertionError(f"Unexpected disk write during risk scoring: {file} ({mode})")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _forbid_write)

    raw = (SAMPLES_DIR / "attachments" / "att_macro_docm_lure.eml").read_bytes()
    assessment = RiskScoringEngine().score_email(raw)
    assert assessment.scoring_mode == "offline"
    assert assessment.threat_class == "malware"
    assert assessment.risk_score >= 20


def test_frontend_scoring_js_uses_safe_dom_apis_only():
    for path in (SCORING_JS, CASES_JS):
        source = path.read_text(encoding="utf-8")
        assert "innerHTML" not in source
        assert "outerHTML" not in source
        assert "insertAdjacentHTML" not in source
        assert "document.write" not in source


def test_scoring_api_xss_payload_rendered_safely_as_json(tmp_path: Path):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "sec.db")})
    client = app.test_client()
    xss_eml = (
        "From: \"<script>alert(1)</script>\" <attacker@evil.invalid>\r\n"
        "Reply-To: <img src=x onerror=alert(1)>@other.invalid\r\n"
        "To: victim@northwind.example\r\n"
        "Subject: <script>alert('xss')</script> Urgent Wire Transfer\r\n"
        "\r\n"
        "https://login.evil.invalid/verify?token=secret123\r\n"
    )
    resp = client.post("/api/scoring/evaluate", json={"raw_email": xss_eml, "save_as_case": True})
    assert resp.status_code == 200
    assert resp.is_json
