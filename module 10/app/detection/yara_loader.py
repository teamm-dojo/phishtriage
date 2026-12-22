"""Centralized, containment-hardened YARA rule loader and compiler (Module 08)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.detection.exceptions import (
    YaraCompileError,
    YaraPathError,
    YaraUnavailableError,
)
from app.detection.yara_models import (
    BACKEND_NATIVE_YARA,
    BACKEND_UNAVAILABLE,
    REQUIRED_RULE_META,
    SCAN_TARGETS,
    SEVERITY_LEVELS,
    YaraRuleInventory,
    YaraRuleMetadata,
    default_rules_dir,
)
from app.logger import logger

try:
    import yara as _yara_module  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - tested via monkeypatching
    _yara_module = None

RULE_EXTENSIONS: frozenset[str] = frozenset({".yar", ".yara"})

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_INCLUDE_DIRECTIVE_RE = re.compile(r"^\s*include\s+[\"']", re.MULTILINE)
_RULE_HEADER_RE = re.compile(
    r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([^{]+))?\s*\{",
    re.MULTILINE,
)
_META_ENTRY_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\"((?:\\.|[^\"\\])*)\"|'((?:\\.|[^'\\])*)'|(\S+))",
    re.MULTILINE,
)
_YARA_ERROR_LINE_RE = re.compile(r"^(?P<fname>.+?)\((?P<line>\d+)\):\s*(?P<detail>.+)$")
_YARA_LINE_ONLY_RE = re.compile(r"\bline\s+(?P<line>\d+)\b", re.IGNORECASE)


def get_yara_module() -> Any | None:
    """Return the native yara module if available, else None."""
    return _yara_module


def is_yara_available() -> bool:
    """Return True only when the genuine native yara-python library is available."""
    mod = get_yara_module()
    return bool(mod is not None and callable(getattr(mod, "compile", None)))


def get_yara_version() -> str | None:
    """Return the native yara-python version string if installed."""
    mod = get_yara_module()
    if not is_yara_available():
        return None
    version = getattr(mod, "YARA_VERSION", None) or getattr(mod, "__version__", None)
    return str(version) if version else None


def _strip_comments_preserve_lines(source: str) -> str:
    """Strip C/C++ style comments while preserving exact line counts."""

    def _replace_block(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    no_block = _BLOCK_COMMENT_RE.sub(_replace_block, source)
    return _LINE_COMMENT_RE.sub("", no_block)


def _extract_meta_block(rule_body: str) -> str:
    """Extract the text inside a rule's meta: section up to strings:/condition:/end."""
    meta_match = re.search(r"^\s*meta\s*:", rule_body, re.MULTILINE)
    if not meta_match:
        return ""
    rest = rule_body[meta_match.end():]
    next_section = re.search(r"^\s*(?:strings|condition)\s*:", rest, re.MULTILINE)
    return rest[:next_section.start()] if next_section else rest


def _extract_rule_block(source: str, start_brace_index: int) -> str:
    """Extract a rule body matching braces starting at start_brace_index."""
    depth = 0
    in_string = False
    escape = False
    quote_char = ""
    i = start_brace_index
    n = len(source)
    while i < n:
        ch = source[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote_char:
                in_string = False
        else:
            if ch in ('"', "'"):
                in_string = True
                quote_char = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return source[start_brace_index + 1 : i]
        i += 1
    return source[start_brace_index + 1 :]


def _unescape_yara_string(value: str) -> str:
    return value.replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")


def _parse_rules_from_source(
    source: str,
    *,
    filename: str,
    default_namespace: str,
    require_full_meta: bool = True,
) -> list[YaraRuleMetadata]:
    """Parse rule identifiers, tags, and metadata from YARA source text."""
    stripped = _strip_comments_preserve_lines(source)

    if _INCLUDE_DIRECTIVE_RE.search(stripped):
        inc_match = _INCLUDE_DIRECTIVE_RE.search(stripped)
        line_no = stripped[: inc_match.start()].count("\n") + 1 if inc_match else 1
        raise YaraCompileError(
            f"External 'include' directives are disabled in {filename} (line {line_no}).",
            filename=filename,
            line_number=line_no,
            detail="include directive rejected by security policy",
        )

    parsed: list[YaraRuleMetadata] = []
    for match in _RULE_HEADER_RE.finditer(stripped):
        rule_id = match.group(1)
        raw_tags = match.group(2) or ""
        tags = [t.strip() for t in raw_tags.split() if t.strip()]
        line_no = stripped[: match.start()].count("\n") + 1

        brace_pos = match.end() - 1
        rule_body = _extract_rule_block(stripped, brace_pos)
        meta_block = _extract_meta_block(rule_body)

        meta: dict[str, str] = {}
        for m in _META_ENTRY_RE.finditer(meta_block):
            key = m.group(1)
            raw_val = m.group(2) if m.group(2) is not None else (
                m.group(3) if m.group(3) is not None else (m.group(4) or "")
            )
            meta[key] = _unescape_yara_string(raw_val)

        if require_full_meta:
            missing = [k for k in REQUIRED_RULE_META if not meta.get(k, "").strip()]
            if missing:
                raise YaraCompileError(
                    f"Rule '{rule_id}' in {filename} (line {line_no}) is missing required metadata: {', '.join(missing)}.",
                    filename=filename,
                    line_number=line_no,
                    detail=f"missing metadata: {', '.join(missing)}",
                )

        severity = meta.get("severity", "INFO").strip().upper()
        if severity not in SEVERITY_LEVELS:
            raise YaraCompileError(
                f"Rule '{rule_id}' in {filename} (line {line_no}) has invalid severity '{severity}'.",
                filename=filename,
                line_number=line_no,
                detail=f"invalid severity '{severity}'",
            )

        scan_target = meta.get("scan_target", default_namespace).strip().lower()
        if require_full_meta and scan_target not in SCAN_TARGETS:
            raise YaraCompileError(
                f"Rule '{rule_id}' in {filename} (line {line_no}) has invalid scan_target '{scan_target}'.",
                filename=filename,
                line_number=line_no,
                detail=f"invalid scan_target '{scan_target}'",
            )

        parsed.append(
            YaraRuleMetadata(
                rule_id=rule_id,
                namespace=scan_target if scan_target in SCAN_TARGETS else default_namespace,
                filename=filename,
                scan_target=scan_target,
                description=meta.get("description", "").strip(),
                author=meta.get("author", "").strip(),
                severity=severity,
                version=meta.get("version", "").strip(),
                explanation=meta.get("explanation", "").strip(),
                tags=tags,
            )
        )

    return parsed


def _parse_compiler_error(exc: Exception, fallback_filename: str | None = None) -> tuple[str | None, int | None, str]:
    """Extract filename, line number, and readable detail from a yara compiler error."""
    raw = str(exc).strip()
    m = _YARA_ERROR_LINE_RE.match(raw)
    if m:
        return m.group("fname"), int(m.group("line")), m.group("detail").strip()
    m_line = _YARA_LINE_ONLY_RE.search(raw)
    if m_line:
        return fallback_filename, int(m_line.group("line")), raw
    return fallback_filename, None, raw


def _validate_approved_root(rules_dir: Path | str, *, approved_base: Path | None = None) -> Path:
    """Validate that rules_dir is a real directory contained within approved_base without symlinks."""
    if rules_dir is None or str(rules_dir).strip() == "":
        raise YaraPathError("Rule directory path cannot be empty.")

    raw_str = str(rules_dir)
    if "\x00" in raw_str:
        raise YaraPathError("Rule directory path contains invalid null byte.")

    base = approved_base or default_rules_dir()
    base_raw = Path(base)
    if base_raw.is_symlink():
        raise YaraPathError(
            f"Approved rule base directory cannot be a symlink: {base_raw.name}.",
            filename=base_raw.name,
        )
    base_real = Path(os.path.realpath(base_raw))

    candidate = Path(rules_dir)
    # Check for explicit traversal segments
    if ".." in candidate.parts:
        raise YaraPathError(
            "Rule directory path must not contain traversal segments ('..').",
            filename=raw_str,
        )

    if not candidate.is_absolute():
        # Resolve relative to approved base parent if pointing at rules/yara, else base
        candidate_resolved = (Path.cwd() / candidate)
    else:
        candidate_resolved = candidate

    if candidate_resolved.is_symlink():
        raise YaraPathError(
            f"Rule directory symlink is rejected: {candidate_resolved.name}.",
            filename=candidate_resolved.name,
        )

    cand_real = Path(os.path.realpath(candidate_resolved))
    try:
        common = Path(os.path.commonpath([str(base_real), str(cand_real)]))
    except ValueError as exc:
        raise YaraPathError(
            "Rule directory lies outside the approved rules root.",
            filename=raw_str,
        ) from exc

    if common != base_real:
        raise YaraPathError(
            "Rule directory escapes the approved local rules directory.",
            filename=raw_str,
        )

    if not cand_real.exists() or not cand_real.is_dir():
        raise YaraPathError(
            f"Rule directory does not exist or is not a directory: {cand_real.name}.",
            filename=cand_real.name,
        )

    return cand_real


def _discover_rule_files(root: Path) -> list[tuple[str, Path]]:
    """Walk root deterministically and reject any symlinked subdir or rule file."""
    discovered: list[tuple[str, Path]] = []

    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        # Sort for deterministic loading order
        dirnames.sort()
        filenames.sort()

        for dname in dirnames:
            dpath = current_path / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(root).as_posix()
                raise YaraPathError(
                    f"Symlinked rule subdirectory rejected: {rel}.",
                    filename=rel,
                )

        for fname in filenames:
            fpath = current_path / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                raise YaraPathError(
                    f"Symlinked rule file rejected: {rel}.",
                    filename=rel,
                )
            if fpath.suffix.lower() not in RULE_EXTENSIONS:
                continue

            real_fpath = Path(os.path.realpath(fpath))
            try:
                common = Path(os.path.commonpath([str(root), str(real_fpath)]))
            except ValueError as exc:
                raise YaraPathError(
                    f"Rule file escapes approved directory: {rel}.",
                    filename=rel,
                ) from exc
            if common != root:
                raise YaraPathError(
                    f"Rule file resolves outside approved directory: {rel}.",
                    filename=rel,
                )
            discovered.append((rel, real_fpath))

    discovered.sort(key=lambda item: item[0])
    return discovered


@dataclass(slots=True)
class CompiledYaraBundle:
    """Compiled native YARA rules grouped by scan target plus metadata inventory."""

    yara_available: bool
    backend: str
    yara_version: str | None
    rules_dir: str
    compiled_by_target: dict[str, Any] = field(default_factory=dict)
    rule_metadata_by_key: dict[tuple[str, str], YaraRuleMetadata] = field(default_factory=dict)
    inventory: YaraRuleInventory = field(
        default_factory=lambda: YaraRuleInventory(
            yara_available=False,
            backend=BACKEND_UNAVAILABLE,
            yara_version=None,
            rules_dir="",
            rule_count=0,
        )
    )


def _check_duplicates_and_collect(
    rules: list[YaraRuleMetadata],
    seen: set[tuple[str, str]],
) -> None:
    for meta in rules:
        key = (meta.namespace, meta.rule_id)
        if key in seen:
            raise YaraCompileError(
                f"Duplicate rule identifier '{meta.rule_id}' in namespace '{meta.namespace}' ({meta.filename}).",
                filename=meta.filename,
                detail=f"duplicate rule '{meta.rule_id}' in namespace '{meta.namespace}'",
            )
        seen.add(key)


def compile_rule_sources(
    sources: dict[str, str],
    *,
    default_namespace: str = "raw_email",
    require_full_meta: bool = False,
    rules_dir_label: str = "<in-memory>",
) -> CompiledYaraBundle:
    """Validate and compile YARA rule sources in memory with includes disabled."""
    if not is_yara_available():
        raise YaraUnavailableError("Native yara-python library is not available.")

    yara_mod = get_yara_module()
    assert yara_mod is not None

    all_metadata: list[YaraRuleMetadata] = []
    metadata_by_key: dict[tuple[str, str], YaraRuleMetadata] = {}
    seen_keys: set[tuple[str, str]] = set()
    sources_by_target: dict[str, dict[str, str]] = {}

    for label in sorted(sources.keys()):
        src = sources[label]
        if not isinstance(src, str) or not src.strip():
            raise YaraCompileError(
                f"Rule source '{label}' is empty.",
                filename=label,
                detail="empty rule source",
            )
        rules_meta = _parse_rules_from_source(
            src,
            filename=label,
            default_namespace=default_namespace,
            require_full_meta=require_full_meta,
        )
        if not rules_meta:
            raise YaraCompileError(
                f"No YARA rule definitions found in '{label}'.",
                filename=label,
                detail="no rule definitions found",
            )
        _check_duplicates_and_collect(rules_meta, seen_keys)

        targets_in_file = {m.namespace for m in rules_meta}
        if len(targets_in_file) > 1:
            raise YaraCompileError(
                f"Rule file '{label}' mixes multiple scan_target values ({', '.join(sorted(targets_in_file))}); keep one scan_target per file.",
                filename=label,
                detail="mixed scan_target values in single file",
            )
        target_ns = next(iter(targets_in_file))
        sources_by_target.setdefault(target_ns, {})[label] = src

        for m in rules_meta:
            all_metadata.append(m)
            metadata_by_key[(m.namespace, m.rule_id)] = m

    compiled_by_target: dict[str, Any] = {}
    for target_ns in sorted(sources_by_target.keys()):
        ns_sources = sources_by_target[target_ns]
        # Compile with explicit filename keys so yara.SyntaxError identifies file & line
        try:
            compiled_by_target[target_ns] = yara_mod.compile(
                sources=ns_sources,
                includes=False,
            )
        except Exception as exc:
            fallback = next(iter(ns_sources.keys()), None)
            fname, line_no, detail = _parse_compiler_error(exc, fallback_filename=fallback)
            loc = f"{fname} (line {line_no})" if (fname and line_no) else (fname or "unknown")
            raise YaraCompileError(
                f"YARA compilation error in {loc}: {detail}",
                filename=fname,
                line_number=line_no,
                detail=detail,
            ) from exc

    rules_by_target: dict[str, int] = {}
    for m in all_metadata:
        rules_by_target[m.namespace] = rules_by_target.get(m.namespace, 0) + 1

    version = get_yara_version()
    inventory = YaraRuleInventory(
        yara_available=True,
        backend=BACKEND_NATIVE_YARA,
        yara_version=version,
        rules_dir=rules_dir_label,
        rule_count=len(all_metadata),
        namespaces=sorted(compiled_by_target.keys()),
        rules_by_target=dict(sorted(rules_by_target.items())),
        rules=all_metadata,
        errors=[],
        loaded_at=datetime.now(timezone.utc).isoformat(),
    )
    return CompiledYaraBundle(
        yara_available=True,
        backend=BACKEND_NATIVE_YARA,
        yara_version=version,
        rules_dir=rules_dir_label,
        compiled_by_target=compiled_by_target,
        rule_metadata_by_key=metadata_by_key,
        inventory=inventory,
    )


def load_and_compile_rules(
    rules_dir: Path | str | None = None,
    *,
    approved_base: Path | None = None,
    require_full_meta: bool = True,
) -> CompiledYaraBundle:
    """Load, validate, and compile bundled .yar/.yara rules from an approved local directory."""
    resolved_base = Path(approved_base) if approved_base is not None else default_rules_dir()
    target_dir = Path(rules_dir) if rules_dir is not None else resolved_base
    loaded_at = datetime.now(timezone.utc).isoformat()

    if not is_yara_available():
        logger.warning("Native yara-python library is unavailable; YARA scanning is disabled.")
        return CompiledYaraBundle(
            yara_available=False,
            backend=BACKEND_UNAVAILABLE,
            yara_version=None,
            rules_dir=str(target_dir),
            inventory=YaraRuleInventory(
                yara_available=False,
                backend=BACKEND_UNAVAILABLE,
                yara_version=None,
                rules_dir=str(target_dir),
                rule_count=0,
                errors=[
                    {
                        "error": "Native yara-python dependency is not installed.",
                        "filename": None,
                        "line_number": None,
                        "detail": "UNAVAILABLE",
                    }
                ],
                loaded_at=loaded_at,
            ),
        )

    safe_root = _validate_approved_root(target_dir, approved_base=resolved_base)
    files = _discover_rule_files(safe_root)
    if not files:
        raise YaraCompileError(
            f"No .yar or .yara rule files found in approved directory '{safe_root.name}'.",
            filename=str(safe_root.name),
            detail="no rule files found",
        )

    sources: dict[str, str] = {}
    for rel_path, real_path in files:
        try:
            sources[rel_path] = real_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise YaraCompileError(
                f"Failed to read rule file '{rel_path}': {type(exc).__name__}.",
                filename=rel_path,
                detail=str(exc),
            ) from exc

    return compile_rule_sources(
        sources,
        default_namespace="raw_email",
        require_full_meta=require_full_meta,
        rules_dir_label=str(safe_root),
    )
