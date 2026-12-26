"""Security & safety guardrail tests for Module 12 SOC Escalation Advisor."""

from __future__ import annotations

import builtins
import socket
import subprocess
from pathlib import Path

from app.escalation import advise_escalation

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"
ESCALATION_JS = Path(__file__).resolve().parents[1] / "app" / "static" / "js" / "escalation.js"


def test_escalation_offline_zero_network_zero_subprocess_zero_disk_writes(monkeypatch):
    def _forbid_net(*args, **kwargs):
        raise AssertionError("Outbound network call attempted during Module 12 escalation!")

    def _forbid_exec(*args, **kwargs):
        raise AssertionError("Subprocess execution attempted during Module 12 escalation!")

    monkeypatch.setattr(socket, "create_connection", _forbid_net)
    monkeypatch.setattr(socket.socket, "connect", _forbid_net)
    monkeypatch.setattr(subprocess, "Popen", _forbid_exec)
    monkeypatch.setattr(subprocess, "run", _forbid_exec)

    real_open = builtins.open

    def _forbid_write(file, mode="r", *args, **kwargs):
        if any(flag in str(mode) for flag in ("w", "a", "x", "+")):
            if "logs" not in str(file):
                raise AssertionError(f"Unexpected disk write during escalation: {file} ({mode})")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _forbid_write)

    raw = (SAMPLES_DIR / "phishing" / "phish_url_shortener_redirect.eml").read_bytes()
    plan = advise_escalation(raw)
    assert plan.advisor_mode == "offline"
    assert plan.all_iocs_defanged is True
    assert "http://" not in plan.user_advisory.body.lower()
    assert "https://" not in plan.user_advisory.body.lower()


def test_frontend_escalation_js_uses_safe_dom_apis_only():
    source = ESCALATION_JS.read_text(encoding="utf-8")
    assert "innerHTML" not in source
    assert "outerHTML" not in source
    assert "insertAdjacentHTML" not in source
    assert "document.write" not in source
