"""Security validation tests for PhishTriage Module 09 (Rule Engine)."""

from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path

import pytest

from app.detection import RuleEngine, RulePathError, YaraEngine, load_detection_rules

MODULE_ROOT = Path(__file__).resolve().parents[1]
SAMPLES_DIR = MODULE_ROOT / "samples"


def test_reject_rule_directory_path_traversal(tmp_path):
    base = tmp_path / "detection"
    base.mkdir()
    with pytest.raises(RulePathError, match="traversal"):
        load_detection_rules(str(base / ".." / "escape"), approved_base=base)


def test_reject_rule_directory_outside_approved_base(tmp_path):
    base = tmp_path / "approved"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    with pytest.raises(RulePathError, match="escapes|outside"):
        load_detection_rules(outside, approved_base=base)


def test_reject_symlinked_rule_file(tmp_path):
    base = tmp_path / "detection"
    base.mkdir()
    secret = tmp_path / "outside.yaml"
    secret.write_text("rules: []\n", encoding="utf-8")
    link = base / "evil.yaml"
    os.symlink(secret, link)
    with pytest.raises(RulePathError, match="Symlinked"):
        load_detection_rules(base, approved_base=base)


def test_reject_symlinked_rule_subdirectory(tmp_path):
    base = tmp_path / "detection"
    base.mkdir()
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    os.symlink(outside, base / "sub")
    with pytest.raises(RulePathError, match="Symlinked"):
        load_detection_rules(base, approved_base=base)


def test_reject_null_byte_in_rule_path(tmp_path):
    base = tmp_path / "detection"
    base.mkdir()
    with pytest.raises(RulePathError, match="null byte"):
        load_detection_rules(str(base) + "\x00bad", approved_base=base)


def test_rule_evaluation_makes_no_network_calls_or_subprocess_execution(monkeypatch):
    def forbid_network(*args, **kwargs):
        raise AssertionError("Outbound network activity is strictly forbidden during rule evaluation!")

    def forbid_exec(*args, **kwargs):
        raise AssertionError("Subprocess/attachment execution is strictly forbidden during rule evaluation!")

    monkeypatch.setattr(socket, "create_connection", forbid_network)
    monkeypatch.setattr(subprocess, "Popen", forbid_exec)
    monkeypatch.setattr(subprocess, "run", forbid_exec)

    engine = RuleEngine()
    yara_engine = YaraEngine()
    for sample in (
        SAMPLES_DIR / "phishing" / "phish_url_shortener_redirect.eml",
        SAMPLES_DIR / "attachments" / "att_macro_docm_lure.eml",
        SAMPLES_DIR / "attachments" / "att_html_phish_form.eml",
    ):
        rep = engine.evaluate_email(sample.read_bytes(), yara_engine=yara_engine)
        assert rep.evaluation_mode == "offline"
        assert rep.rules_matched >= 1


def test_rule_engine_does_not_write_attachments_to_disk(tmp_path, monkeypatch):
    raw = (SAMPLES_DIR / "attachments" / "att_double_extension_inert.eml").read_bytes()
    before_files = set(tmp_path.rglob("*"))
    monkeypatch.chdir(tmp_path)
    engine = RuleEngine()
    yara_engine = YaraEngine()
    rep = engine.evaluate_email(raw, yara_engine=yara_engine)
    assert rep.rules_matched >= 1
    assert set(tmp_path.rglob("*")) == before_files


def test_no_eval_exec_in_rule_engine_sources():
    import ast

    det_dir = MODULE_ROOT / "app" / "detection"
    forbidden = {"eval", "exec", "compile", "__import__"}
    for name in ("rule_engine.py", "rule_loader.py", "rule_models.py", "rule_validator.py", "evidence_adapter.py"):
        src = (det_dir / name).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden, f"Forbidden call {node.func.id}() in {name}"


def test_rules_frontend_uses_safe_dom_rendering():
    js_src = (MODULE_ROOT / "app" / "static" / "js" / "rules.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js_src
    assert "outerHTML" not in js_src
    assert "document.write" not in js_src
