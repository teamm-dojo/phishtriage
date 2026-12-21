"""Security validation tests for PhishTriage Module 08 (YARA Detection Engine)."""

from __future__ import annotations

import builtins
import socket
import subprocess
from pathlib import Path

import pytest

from app import create_app
from app.detection import (
    YaraCompileError,
    YaraEngine,
    YaraPathError,
    compile_rule_sources,
    load_and_compile_rules,
)

ROOT_DIR = Path(__file__).resolve().parents[1]


def test_rule_path_traversal_and_escape_rejected(tmp_path: Path):
    approved = tmp_path / "approved_rules"
    approved.mkdir()
    outside = tmp_path / "outside_rules"
    outside.mkdir()
    (outside / "evil.yar").write_text('rule Evil { strings: $a = "x" condition: $a }', encoding="utf-8")

    with pytest.raises(YaraPathError):
        load_and_compile_rules(outside, approved_base=approved)

    with pytest.raises(YaraPathError):
        load_and_compile_rules(str(approved / ".." / "outside_rules"), approved_base=approved)

    with pytest.raises(YaraPathError):
        load_and_compile_rules("", approved_base=approved)


def test_symlinked_rule_file_and_directory_rejected(tmp_path: Path):
    approved = tmp_path / "approved_rules"
    approved.mkdir()
    outside = tmp_path / "outside.yar"
    outside.write_text('rule Outside { strings: $a = "x" condition: $a }', encoding="utf-8")

    # Symlinked rule file
    sym_file = approved / "sym.yar"
    sym_file.symlink_to(outside)
    with pytest.raises(YaraPathError) as exc_info:
        load_and_compile_rules(approved, approved_base=approved)
    assert "symlink" in str(exc_info.value).lower()
    sym_file.unlink()

    # Symlinked subdirectory
    outside_dir = tmp_path / "ext_dir"
    outside_dir.mkdir()
    sym_dir = approved / "ext"
    sym_dir.symlink_to(outside_dir)
    with pytest.raises(YaraPathError) as exc_info2:
        load_and_compile_rules(approved, approved_base=approved)
    assert "symlink" in str(exc_info2.value).lower()


def test_external_include_directive_rejected():
    src = 'include "/etc/passwd"\nrule Inc_Test { strings: $a = "x" condition: $a }\n'
    with pytest.raises(YaraCompileError) as exc_info:
        compile_rule_sources({"inc.yar": src})
    assert "include" in str(exc_info.value).lower()
    assert exc_info.value.line_number == 1


def test_offline_zero_network_zero_subprocess_zero_disk_writes(monkeypatch, tmp_path: Path):
    engine = YaraEngine()

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Outbound network call attempted during YARA scan!")

    def _forbid_exec(*args, **kwargs):
        raise AssertionError("Subprocess execution attempted during YARA scan!")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)
    monkeypatch.setattr(subprocess, "Popen", _forbid_exec)
    monkeypatch.setattr(subprocess, "run", _forbid_exec)

    real_open = builtins.open

    def _forbid_write_open(file, mode="r", *args, **kwargs):
        if any(flag in str(mode) for flag in ("w", "a", "x", "+")):
            # Allow logger writes only if explicitly under logs/
            target_str = str(file)
            if "logs" not in target_str:
                raise AssertionError(f"Unexpected disk write during YARA scan: {target_str} ({mode})")
        return real_open(file, mode, *args, **kwargs)

    before_entries = set(tmp_path.iterdir())
    monkeypatch.setattr(builtins, "open", _forbid_write_open)

    sample_eml = (
        "From: sender@alert.invalid\r\n"
        "Reply-To: verify@external-helpdesk.invalid\r\n"
        "To: user@northwind.example\r\n"
        "Subject: Security Check\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"secb\"\r\n"
        "\r\n"
        "--secb\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Check https://should-never-be-fetched.invalid/login PHISHTRIAGE_SYNTHETIC_PHISH_BODY\r\n"
        "--secb\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=\"payload.pdf.exe\"\r\n\r\n"
        "MZ\x90\x00synthetic_pe PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST\r\n"
        "--secb--\r\n"
    )
    report = engine.scan_email(sample_eml)
    assert report.status == "MATCHED"
    assert report.executed is False
    assert report.written_to_disk is False
    assert set(tmp_path.iterdir()) == before_entries


def test_frontend_js_avoids_unsafe_inner_html():
    for js_name in ("yara.js", "cases.js"):
        source = (ROOT_DIR / "app" / "static" / "js" / js_name).read_text(encoding="utf-8")
        assert ".innerHTML" not in source
        assert "document.write(" not in source


def test_api_blocks_arbitrary_rules_and_hides_stack_traces(tmp_path: Path):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "sec.db")})
    client = app.test_client()

    for bad_payload in (
        {"raw_email": "From: a@b.example\r\n\r\nhi", "rules": "rule X { condition: true }"},
        {"raw_email": "From: a@b.example\r\n\r\nhi", "rule_source": "rule X { condition: true }"},
        {"raw_email": "From: a@b.example\r\n\r\nhi", "rules_dir": "/etc"},
    ):
        resp = client.post("/api/yara/scan", json=bad_payload)
        assert resp.status_code == 400
        assert "Traceback" not in resp.get_data(as_text=True)

    # Also block multipart arbitrary rule parameter
    resp2 = client.post(
        "/api/yara/scan",
        data={"raw_email": "From: a@b.example\r\n\r\nhi", "rule": "rule X { condition: true }"},
    )
    assert resp2.status_code == 400
