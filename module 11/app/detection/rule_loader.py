"""Containment-hardened YAML detection rule loader (Module 09)."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.detection.exceptions import RuleLoadError, RulePathError, RuleSchemaError
from app.detection.rule_models import (
    DetectionRule,
    RuleConfig,
    RuleInventory,
    default_detection_rules_dir,
)
from app.detection.rule_validator import safe_load_yaml_text, validate_rule_dict

YAML_EXTENSIONS: frozenset[str] = frozenset({".yaml", ".yml"})


def _validate_approved_root(
    rules_dir: Path | str,
    *,
    approved_base: Path | None = None,
) -> Path:
    """Validate that rules_dir is contained within approved_base with no symlinks."""
    if rules_dir is None or str(rules_dir).strip() == "":
        raise RulePathError("Detection rule directory path cannot be empty.")

    raw_str = str(rules_dir)
    if "\x00" in raw_str:
        raise RulePathError("Detection rule directory path contains invalid null byte.")

    base = approved_base or default_detection_rules_dir()
    base_raw = Path(base)
    if base_raw.is_symlink():
        raise RulePathError(
            f"Approved detection rule base cannot be a symlink: {base_raw.name}.",
            filename=base_raw.name,
        )
    base_real = Path(os.path.realpath(base_raw))

    candidate = Path(rules_dir)
    if ".." in candidate.parts:
        raise RulePathError(
            "Detection rule directory path must not contain traversal segments ('..').",
            filename=raw_str,
        )

    candidate_resolved = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    if candidate_resolved.is_symlink():
        raise RulePathError(
            f"Symlinked detection rule directory rejected: {candidate_resolved.name}.",
            filename=candidate_resolved.name,
        )

    cand_real = Path(os.path.realpath(candidate_resolved))
    try:
        common = Path(os.path.commonpath([str(base_real), str(cand_real)]))
    except ValueError as exc:
        raise RulePathError(
            "Detection rule directory lies outside the approved rules root.",
            filename=raw_str,
        ) from exc

    if common != base_real:
        raise RulePathError(
            "Detection rule directory escapes the approved local rules directory.",
            filename=raw_str,
        )

    if not cand_real.exists() or not cand_real.is_dir():
        raise RulePathError(
            f"Detection rule directory does not exist or is not a directory: {cand_real.name}.",
            filename=cand_real.name,
        )

    return cand_real


def _discover_yaml_files(root: Path) -> list[tuple[str, Path]]:
    """Walk root deterministically and reject any symlinked subdirectories or files."""
    discovered: list[tuple[str, Path]] = []

    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        dirnames.sort()
        filenames.sort()

        for dname in dirnames:
            dpath = current_path / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(root).as_posix()
                raise RulePathError(
                    f"Symlinked detection rule subdirectory rejected: {rel}.",
                    filename=rel,
                )

        for fname in filenames:
            fpath = current_path / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                raise RulePathError(
                    f"Symlinked detection rule file rejected: {rel}.",
                    filename=rel,
                )
            if fpath.suffix.lower() not in YAML_EXTENSIONS:
                continue

            real_fpath = Path(os.path.realpath(fpath))
            try:
                common = Path(os.path.commonpath([str(root), str(real_fpath)]))
            except ValueError as exc:
                raise RulePathError(
                    f"Detection rule file escapes approved directory: {rel}.",
                    filename=rel,
                ) from exc
            if common != root:
                raise RulePathError(
                    f"Detection rule file resolves outside approved directory: {rel}.",
                    filename=rel,
                )
            discovered.append((rel, real_fpath))

    discovered.sort(key=lambda item: item[0])
    return discovered


def _compute_catalog_version(rules: list[DetectionRule]) -> str:
    """Compute a stable catalog version hash from rule IDs and versions."""
    digest = hashlib.sha256()
    for rule in sorted(rules, key=lambda r: r.id):
        digest.update(f"{rule.id}:{rule.version}:{int(rule.enabled)}:{rule.weight};".encode("utf-8"))
    return f"1.0-{digest.hexdigest()[:8]}"


def _extract_rule_mappings(data: Any, *, filename: str) -> list[Any]:
    """Support either a top-level list of rules, a {'rules': [...]} mapping, or a single rule."""
    if isinstance(data, list):
        if not data:
            raise RuleSchemaError(
                f"YAML rule file '{filename}' contains an empty rule list.",
                filename=filename,
                detail="empty rule list",
            )
        return data
    if isinstance(data, dict):
        if "rules" in data:
            extra = set(data.keys()) - {"rules"}
            if extra:
                raise RuleSchemaError(
                    f"YAML rule file '{filename}' has unexpected top-level keys: {', '.join(sorted(extra))}.",
                    filename=filename,
                    detail="unexpected top-level keys",
                )
            rules_list = data["rules"]
            if not isinstance(rules_list, list) or not rules_list:
                raise RuleSchemaError(
                    f"YAML rule file '{filename}': 'rules' must be a non-empty list.",
                    filename=filename,
                    detail="invalid rules list",
                )
            return rules_list
        return [data]
    raise RuleSchemaError(
        f"YAML rule file '{filename}' must contain a rule mapping, a list of rules, or a 'rules' mapping.",
        filename=filename,
        detail="invalid top-level YAML type",
    )


def load_rules_from_sources(
    sources: dict[str, str],
    *,
    config: RuleConfig | None = None,
    rules_dir_label: str = "<in-memory>",
) -> RuleInventory:
    """Validate and load YAML rules from in-memory source text with strict limits."""
    cfg = config or RuleConfig()
    rules: list[DetectionRule] = []
    seen_ids: dict[str, str] = {}

    for label in sorted(sources.keys()):
        raw_text = sources[label]
        if len(raw_text.encode("utf-8")) > cfg.max_rule_file_bytes:
            raise RuleLoadError(
                f"Rule file '{label}' exceeds maximum size of {cfg.max_rule_file_bytes} bytes.",
                filename=label,
                detail="oversized rule file",
            )
        parsed = safe_load_yaml_text(
            raw_text,
            filename=label,
            max_aliases=cfg.max_yaml_aliases,
            max_events=cfg.max_yaml_events,
        )
        entries = _extract_rule_mappings(parsed, filename=label)
        for entry in entries:
            rule = validate_rule_dict(
                entry,
                filename=label,
                max_nesting_depth=cfg.max_nesting_depth,
                max_conditions=cfg.max_conditions_per_rule,
            )
            if rule.id in seen_ids:
                raise RuleSchemaError(
                    f"Duplicate rule identifier '{rule.id}' in '{label}' (already defined in '{seen_ids[rule.id]}').",
                    filename=label,
                    rule_id=rule.id,
                    detail="duplicate rule id",
                )
            seen_ids[rule.id] = label
            rules.append(rule)
            if len(rules) > cfg.max_rules_total:
                raise RuleLoadError(
                    f"Total loaded rules exceed maximum limit ({cfg.max_rules_total}).",
                    filename=label,
                    rule_id=rule.id,
                    detail="excessive rule count",
                )

    rules.sort(key=lambda r: (r.filename, r.id))
    categories: dict[str, int] = {}
    for r in rules:
        categories[r.category] = categories.get(r.category, 0) + 1

    enabled_count = sum(1 for r in rules if r.enabled)
    return RuleInventory(
        catalog_version=_compute_catalog_version(rules),
        rules_dir=rules_dir_label,
        total_rules=len(rules),
        enabled_rules=enabled_count,
        disabled_rules=len(rules) - enabled_count,
        categories=dict(sorted(categories.items())),
        rules=rules,
        loaded_at=datetime.now(timezone.utc).isoformat(),
    )


def load_detection_rules(
    rules_dir: Path | str | None = None,
    *,
    approved_base: Path | None = None,
    config: RuleConfig | None = None,
) -> RuleInventory:
    """Load and validate all YAML detection rules from an approved local directory."""
    cfg = config or RuleConfig()
    resolved_base = Path(approved_base) if approved_base is not None else default_detection_rules_dir()
    target_dir = Path(rules_dir) if rules_dir is not None else resolved_base
    safe_root = _validate_approved_root(target_dir, approved_base=resolved_base)
    files = _discover_yaml_files(safe_root)
    if not files:
        raise RuleLoadError(
            f"No .yaml or .yml detection rule files found in '{safe_root.name}'.",
            filename=safe_root.name,
            detail="no rule files found",
        )

    sources: dict[str, str] = {}
    for rel_path, real_path in files:
        try:
            size = real_path.stat().st_size
            if size > cfg.max_rule_file_bytes:
                raise RuleLoadError(
                    f"Rule file '{rel_path}' ({size} bytes) exceeds maximum size of {cfg.max_rule_file_bytes} bytes.",
                    filename=rel_path,
                    detail="oversized rule file",
                )
            sources[rel_path] = real_path.read_text(encoding="utf-8")
        except RuleLoadError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise RuleLoadError(
                f"Failed to read rule file '{rel_path}': {type(exc).__name__}.",
                filename=rel_path,
                detail=str(exc),
            ) from exc

    return load_rules_from_sources(
        sources,
        config=cfg,
        rules_dir_label=str(safe_root),
    )
