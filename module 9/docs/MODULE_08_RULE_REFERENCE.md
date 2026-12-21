# PhishTriage — Module 08 YARA Rule Reference

All 23 bundled rules are **original, defensive, harmless rules** maintained under `rules/yara/` with `includes=False`. Every rule includes `description`, `author`, `severity`, `scan_target`, `version`, and `explanation` metadata. No real malware samples are included or referenced.

## Inventory Summary

| Namespace / `scan_target` | File | Rule Count |
| --- | --- | --- |
| `headers` | `rules/yara/headers/header_suspicious.yar` | 4 |
| `body_text` | `rules/yara/body/body_phishing_text.yar` | 5 |
| `body_html` | `rules/yara/body/body_phishing_html.yar` | 4 |
| `attachment` | `rules/yara/attachments/attachment_suspicious.yar` | 8 |
| `raw_email` | `rules/yara/attachments/raw_email_markers.yar` | 2 |
| **Total** | **5 rule files** | **23 rules** |

## Email Headers (`headers`)

| Rule ID | Severity | Version | Purpose |
| --- | --- | --- | --- |
| `PT_HDR_ReplyTo_Suspicious_Pattern` | `MEDIUM` | `1.0.0` | Detects suspicious Reply-To `.invalid` or lure-themed domains indicating reply redirection. |
| `PT_HDR_Auth_Failure_Indicators` | `MEDIUM` | `1.0.0` | Detects `Authentication-Results` headers reporting `spf=fail`/`softfail`, `dkim=fail`, or `dmarc=fail`. |
| `PT_HDR_Suspicious_Mailer_Agent` | `LOW` | `1.0.0` | Detects bulk or scripted `X-Mailer` identifiers (`BulkMailer`, `PHPMailer`, `PT-TEST-MAILER`). |
| `PT_HDR_Synthetic_Spoof_Marker` | `HIGH` | `1.0.0` | Harmless synthetic marker `PHISHTRIAGE_TEST_HEADER_SPOOF` for automated testing. |

## Plain-Text Email Body (`body_text`)

| Rule ID | Severity | Version | Purpose |
| --- | --- | --- | --- |
| `PT_BODY_Credential_Harvest_Request` | `HIGH` | `1.0.0` | Requires credential/password/quota phrases combined with urgency or link/action terms. |
| `PT_BODY_Urgent_Account_Verification` | `MEDIUM` | `1.0.0` | Detects urgent suspension/expiry warnings paired with account verification prompts. |
| `PT_BODY_Suspicious_Payment_Request` | `HIGH` | `1.0.0` | Detects bank detail changes, wire transfer, routing, or remittance redirection cues with invoice/payment context. |
| `PT_BODY_BEC_Executive_Lure` | `MEDIUM` | `1.0.0` | Detects BEC executive-favor, secrecy, gift-card, or vendor-onboarding lures with action context. |
| `PT_BODY_Synthetic_Phish_Marker` | `HIGH` | `1.0.0` | Harmless synthetic marker `PHISHTRIAGE_SYNTHETIC_PHISH_BODY` for automated testing. |

## HTML Email Body (`body_html`)

| Rule ID | Severity | Version | Purpose |
| --- | --- | --- | --- |
| `PT_HTML_Password_Form_Suspicious` | `HIGH` | `1.0.0` | Detects `<form>` combined with `type="password"` and external `action` or credential cues. |
| `PT_HTML_Obfuscated_Script_Indicators` | `HIGH` | `1.0.0` | Detects `<script>` paired with `atob(`, `unescape(`, `String.fromCharCode(`, `eval(`, or `document.write(`. |
| `PT_HTML_Suspicious_Embedded_Content` | `MEDIUM` | `1.0.0` | Detects `<iframe>`, `<meta http-equiv="refresh">`, `data:text/html;base64,`, `<object>`, or `<embed>`. |
| `PT_HTML_Synthetic_Lure_Marker` | `HIGH` | `1.0.0` | Harmless synthetic marker `PHISHTRIAGE_SYNTHETIC_HTML_LURE` for automated testing. |

## Decoded Attachment Bytes (`attachment`)

| Rule ID | Severity | Version | Purpose |
| --- | --- | --- | --- |
| `PT_ATT_PE_Executable_Signature` | `HIGH` | `1.0.0` | Detects Windows PE/MZ header (`uint16(0) == 0x5A4D`) with size/stub/synthetic-fixture verification. |
| `PT_ATT_ELF_Executable_Signature` | `HIGH` | `1.0.0` | Detects Linux/UNIX ELF header (`0x464C457F` at offset 0). |
| `PT_ATT_Script_Suspicious_Patterns` | `HIGH` | `1.0.0` | Detects scripting/download automation primitives (`WScript.Shell`, `CreateObject`, `Invoke-Expression`, `-EncodedCommand`, etc.). |
| `PT_ATT_Document_Macro_Indicators` | `HIGH` | `1.0.0` | Detects Office VBA macro containers (`vbaProject.bin`, `_VBA_PROJECT_CUR`, `xl/macrosheets/`), `DDEAUTO`, or multiple auto-exec triggers. |
| `PT_ATT_PDF_Active_Content` | `MEDIUM` | `1.0.0` | Detects `%PDF-` at offset 0 combined with `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, or `/EmbeddedFile`. |
| `PT_ATT_Embedded_Command_Strings` | `MEDIUM` | `1.0.0` | Detects embedded shell/dropper command strings (`cmd.exe /c`, `powershell -enc`, `certutil -urlcache`, `mshta http`, etc.). |
| `PT_ATT_HTML_Credential_Form` | `HIGH` | `1.0.0` | Detects HTML attachments containing password forms or obfuscated JavaScript. |
| `PT_ATT_Synthetic_Test_Marker` | `HIGH` | `1.0.0` | Harmless synthetic marker `PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST` (no executable payload). |

## Raw RFC 5322 Email (`raw_email`)

| Rule ID | Severity | Version | Purpose |
| --- | --- | --- | --- |
| `PT_RAW_Double_Extension_Attachment_Header` | `HIGH` | `1.0.0` | Detects double-extension attachment filenames (e.g., `.pdf.exe`, `.pdf.js`) in raw MIME headers. |
| `PT_RAW_Synthetic_Threat_Marker` | `HIGH` | `1.0.0` | Harmless synthetic marker `PHISHTRIAGE_SYNTHETIC_RAW_MARKER` for raw email testing. |

## False-Positive Notes

- Rules requiring combined indicators (e.g., credential + urgency, `<form>` + `type="password"`, `%PDF-` + active tokens) were validated against all 4 benign samples (`benign_*.eml`) and 2 harmless attachment samples (`att_harmless_text.eml`, `att_harmless_pdf_fixture.eml`), producing **0 false positives**.
