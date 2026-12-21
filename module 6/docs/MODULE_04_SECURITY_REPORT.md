# Module 04 — Security Report

## Threat Model Scope

All uploaded `.eml` files, `.mbox` mailboxes, raw email text, and browser-supplied metadata (filenames, `Content-Type` headers) are treated as **untrusted and potentially malicious**.

---

## Security Controls Implemented & Verified

| Control | Implementation | Verification |
| --- | --- | --- |
| Path traversal blocking | Raw `Content-Disposition` filename extraction + `validate_upload_filename()` checks raw, URL-decoded, and double-decoded forms for `..`, `/`, `\`, Windows drive prefixes, and null bytes | `test_unsafe_filenames_rejected`, `test_path_traversal_and_unsafe_uploads_blocked`, live validation |
| Sample directory isolation | `resolve_safe_child_path()` enforces containment inside `samples/` and rejects symlinks on every path component; re-validated at read time | `test_resolve_safe_child_path_blocks_traversal_and_symlinks`, `test_invalid_manifest_and_symlink_escape_rejected` |
| Unsupported format & archive rejection | Rejects `.zip`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.rar`, `.7z`, and arbitrary extensions with HTTP `415`; never extracts archives | `test_unsupported_extensions_and_archives_rejected` |
| Upload & message size caps | Enforces `MAX_CONTENT_LENGTH` (`16 MB` default, JSON `413`), `PHISHTRIAGE_MAX_MESSAGE_MB` (`5 MB`), and `PHISHTRIAGE_MAX_MBOX_MESSAGES` (`100`) using byte-offset pre-check | `test_oversized_upload_returns_413_json`, `test_mbox_truncation_and_oversized_single_message`, live validation |
| Request limit bypass prevention | Client `max_messages` is clamped with `min(max_messages, limits.max_mbox_messages)` | `test_mbox_ingestion_api_truncation_and_persistence`, live validation |
| Secure temp files & cleanup | `tempfile.mkstemp()` with POSIX `0600`, handle close + `os.unlink()` in `finally` | `test_mbox_empty_malformed_and_temp_cleanup`, `test_temp_files_cleaned_up_on_success_and_error`, live validation |
| XSS & SQLi prevention | Parameterized SQL via Module 03; frontend uses `createElement`, `textContent`, `replaceChildren()`; HTML email preview stays in `<iframe sandbox="">` | `test_xss_and_sqli_payloads_stored_safely`, `node --check app/static/js/app.js` |
| Offline-only guarantee | Zero outbound HTTP clients; monkeypatched `socket.create_connection` verified zero network calls during ingestion | `test_no_outbound_network_calls_during_ingestion` |
| Attachment safety | Never written to disk, extracted, or executed; only metadata + SHA-256/MD5 recorded | Live validation (`delivery_label.pdf.exe` absent from temp dir and repo root) |
| Safe logging & errors | Logs batch IDs, counts, and durations only (no email bodies); API errors omit SQL, stack traces, and filesystem paths | Code review & negative test assertions |

## Key Discovery During Testing

During automated testing, Werkzeug's multipart parser automatically stripped `../` from `FileStorage.filename`, which initially masked a raw `filename="../evil.eml"` traversal attempt as `evil.eml`. We added `_get_uploaded_filename()` in `app/ingestion_api.py` to inspect the raw `Content-Disposition` header so traversal attempts are explicitly rejected with HTTP `400`.

## Remaining Limitations

- No authentication/authorization (local-only usage required).
- No antivirus/YARA/static attachment analysis yet (deferred to Modules 07–08).
- Sample files use only fictional identities, `.example`/`.invalid` domains, and RFC 5737 documentation IPs.
