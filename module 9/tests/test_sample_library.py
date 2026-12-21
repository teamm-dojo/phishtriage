"""Tests for the synthetic sample library and manifest security (Module 04)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.ingestion import (
    SampleLibrary,
    SampleLibraryError,
    SampleNotFoundError,
    ValidationError,
    default_samples_dir,
)


def test_default_sample_library_loads_all_categories():
    lib = SampleLibrary(default_samples_dir())
    all_samples = lib.list_samples()
    assert len(all_samples) >= 18

    categories = {s.category for s in all_samples}
    assert categories == {"benign", "phishing", "bec", "attachments", "malformed", "mailboxes"}

    phishing = lib.list_samples(category="phishing")
    assert len(phishing) >= 3
    assert all(s.synthetic is True for s in all_samples)

    # Every sample listed in manifest exists and loads cleanly
    for s in all_samples:
        desc, raw = lib.load_sample_bytes(s.id)
        assert desc.id == s.id
        assert len(raw) > 0

    with pytest.raises(ValidationError):
        lib.list_samples(category="unknown")
    with pytest.raises(SampleNotFoundError):
        lib.get_sample("does-not-exist")


def test_invalid_manifest_and_symlink_escape_rejected(tmp_path: Path):
    sdir = tmp_path / "samples"
    sdir.mkdir()
    outside = tmp_path / "secret.eml"
    outside.write_bytes(b"secret")

    # Missing manifest
    with pytest.raises(SampleLibraryError):
        SampleLibrary(sdir).list_samples()

    # Non-synthetic sample rejected
    (sdir / "manifest.json").write_text(
        json.dumps({
            "version": 1,
            "samples": [{
                "id": "real-sample",
                "name": "Real",
                "category": "benign",
                "description": "Not allowed",
                "filename": "a.eml",
                "source_type": "EML_FILE",
                "synthetic": False,
            }],
        }),
        encoding="utf-8",
    )
    with pytest.raises(SampleLibraryError):
        SampleLibrary(sdir).reload()

    # Traversal in manifest rejected
    (sdir / "manifest.json").write_text(
        json.dumps({
            "version": 1,
            "samples": [{
                "id": "escape-sample",
                "name": "Escape",
                "category": "benign",
                "description": "Traversal attempt",
                "filename": "../secret.eml",
                "source_type": "EML_FILE",
                "synthetic": True,
            }],
        }),
        encoding="utf-8",
    )
    with pytest.raises(SampleLibraryError):
        SampleLibrary(sdir).reload()

    # Symlink created pointing outside samples dir
    sym = sdir / "sym.eml"
    sym.symlink_to(outside)
    (sdir / "manifest.json").write_text(
        json.dumps({
            "version": 1,
            "samples": [{
                "id": "sym-sample",
                "name": "Symlink",
                "category": "benign",
                "description": "Symlink escape",
                "filename": "sym.eml",
                "source_type": "EML_FILE",
                "synthetic": True,
            }],
        }),
        encoding="utf-8",
    )
    with pytest.raises(SampleLibraryError):
        SampleLibrary(sdir).reload()
